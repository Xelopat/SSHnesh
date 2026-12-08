use super::*;
use crate::{active, mcp::{self, ApprovalChoice}, script_launch::{Script, ScriptApproval, ScriptScope}};
use crate::profiles::OperationAccess;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

enum RelayEvent {
    Stage(&'static str, u64),
    Approval { id: Uuid, message: String, can_remember: bool, decision: oneshot::Sender<ApprovalChoice> },
}

tokio::task_local! {
    static RELAY: mpsc::UnboundedSender<RelayEvent>;
    static CHAT_APPROVALS: bool;
}

fn stage(message:&'static str, seconds:u64) {
    let _=RELAY.try_with(|tx|tx.send(RelayEvent::Stage(message, seconds)));
}
fn remote_dir(s:&str)->&str {
    if !s.is_empty() && s.bytes().all(|b|b==b'/') { "/" } else { s.trim_end_matches('/') }
}

#[derive(Clone)]
pub(crate) struct Grant {
    card: Value,
    conn: Connection,
    client: String,
    thread: Option<Uuid>,
    local: PathBuf,
    remote: String,
    requested_remote: String,
    login: String,
    port:u16,
    service: Option<String>,
    pub(super) restart_approved: bool,
    script_approvals: std::collections::HashSet<String>,
}
fn display_directory(path: &Path) -> String {
    let path = path.to_string_lossy();
    #[cfg(windows)]
    if let Some(drive_path) = path.strip_prefix(r"\\?\") {
        if drive_path.as_bytes().get(1) == Some(&b':') {
            return drive_path.to_owned();
        }
    }
    path.into_owned()
}

async fn release_operation(
    conn: &Connection,
    action: &str,
    root: &str,
    unit: &str,
    extra: &[&str],
) -> Result<Value, String> {
    release_operation_checked(conn, action, root, unit, extra, || Ok(())).await
}

async fn release_operation_checked(
    conn: &Connection,
    action: &str,
    root: &str,
    unit: &str,
    extra: &[&str],
    before_exec: impl FnOnce() -> Result<(), String>,
) -> Result<Value, String> {
    let quote = crate::script_launch::shell_word;
    let script = include_str!("release.py").trim_start_matches('\u{feff}');
    let args = [action, root, unit]
        .into_iter()
        .chain(extra.iter().copied())
        .map(quote)
        .collect::<Vec<_>>()
        .join(" ");
    let reply = mcp::run_checked(
        conn,
        format!("/usr/bin/python3 -I -c {} {args}", quote(script)),
        None,
        before_exec,
    )
    .await?;
    if reply["exitCode"] != 0 {
        return Err(format!(
            "Операция релиза не выполнена: {}",
            reply["stderr"].as_str().unwrap_or("").trim()
        ));
    }
    serde_json::from_str(reply["stdout"].as_str().unwrap_or(""))
        .map_err(|_| "Сервер вернул неполный результат проверки релиза.".into())
}
async fn project_listing(grant: &Grant, directory: Option<&str>) -> Result<Value, String> {
    let ftp = ssh::sftp(&grant.conn).await?;
    let root = ftp
        .canonicalize(&grant.remote)
        .await
        .map_err(|e| e.to_string())?;
    let request = match directory {
        None => root.clone(),
        Some(s) if s.starts_with('/') => s.to_owned(),
        Some(s) => format!("{}/{s}",root.trim_end_matches('/')),
    };
    let dir = ftp.canonicalize(request).await.map_err(|e| e.to_string())?;
    if dir != root && !dir.starts_with(&(root.trim_end_matches('/').to_owned() + "/")) {
        return Err("Папка находится вне проекта.".into());
    }
    let mut entries:Vec<_>=ftp.read_dir(&dir).await.map_err(|e|e.to_string())?.take(1001).map(|item|{
        let kind=item.file_type();
        json!({"name":item.file_name(),"type":if kind.is_dir(){"directory"}else if kind.is_file(){"file"}else if kind.is_symlink(){"link"}else{"other"},"bytes":item.metadata().size})
    }).collect();
    let truncated = entries.len() > 1000;
    entries.truncate(1000);
    Ok(json!({"root":root,"directory":dir,"entries":entries,"truncated":truncated}))
}

pub(super) fn start(app: App) -> std::io::Result<()> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let token = Uuid::new_v4().to_string();
    profiles::write_json(
        &app.profiles_path.with_file_name("mcp-window.json"),
        &json!({"port":listener.local_addr()?.port(),"token":token}),
        false,
    )?;
    tauri::async_runtime::spawn(async move {
        let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
            return;
        };
        let slots = Arc::new(tokio::sync::Semaphore::new(8));
        while let Ok((socket, _)) = listener.accept().await {
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let (app, token) = (app.clone(), token.clone());
            tauri::async_runtime::spawn(async move {
                let _slot = slot;
                let (read, mut write) = socket.into_split();
                let mut reader = BufReader::new(read).take(8192);
                let mut line = String::new();
                if !matches!(
                    tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line)).await,
                    Ok(Ok(_))
                ) || !line.ends_with('\n')
                {
                    return;
                }
                let Ok(req) = serde_json::from_str::<Value>(&line) else {
                    return;
                };
                if req["token"].as_str() != Some(&token) {
                    return;
                }
                if req["name"] == "client_session" {
                    let Some(client) = req["client"]
                        .as_str()
                        .filter(|s| Uuid::parse_str(s).is_ok())
                    else {
                        return;
                    };
                    drop(_slot);
                    if write.write_all(b"1").await.is_ok() {
                        let _ = reader.read(&mut [0]).await;
                    }
                    app.inner
                        .lock()
                        .unwrap()
                        .mcp_connections
                        .retain(|_, g| g.client != client);
                    return;
                }
                let mut decision_frame = Vec::new();
                let mut approval = None::<(Uuid, oneshot::Sender<ApprovalChoice>)>;
                let (tx,mut events)=mpsc::unbounded_channel();
                let task=RELAY.scope(tx, CHAT_APPROVALS.scope(req["chatApprovals"] == true, operate(&app,&req)));
                tokio::pin!(task);
                let mut last="обработка запроса";
                let script = req["name"] == "run_script";
                let end=tokio::time::Instant::now()+Duration::from_secs(if script { 600 } else { 170 });
                let mut deadline=end;
                let reply=loop {
                    tokio::select! {
                        biased;
                        read=reader.read_until(b'\n', &mut decision_frame)=>{
                            let Some((id, decision)) = approval.take() else {
                                break json!({"cancelled":true});
                            };
                            let answer = match read {
                                Ok(n) if n > 0 && decision_frame.ends_with(b"\n") => serde_json::from_slice::<Value>(&decision_frame).ok(),
                                _ => None,
                            };
                            decision_frame.clear();
                            let Some(choice) = answer.filter(|v| v["approvalId"].as_str().and_then(|s| Uuid::parse_str(s).ok()) == Some(id))
                                .and_then(|v| serde_json::from_value(v["choice"].clone()).ok().or_else(|| {
                                    v["allowed"].as_bool().map(|allowed| if allowed { ApprovalChoice::Once } else { ApprovalChoice::Deny })
                                })) else {
                                break json!({"cancelled":true});
                            };
                            let _ = decision.send(choice);
                        },
                        _=tokio::time::sleep_until(deadline)=>break if script {
                            json!({"error":format!("Истекло время ожидания. Этап: {last}. Если скрипт уже отправлен, результат неизвестен. Проверьте сервер перед повтором.")})
                        } else { json!({"error":format!("Истекло время ожидания. Этап: {last}.")}) },
                        result=&mut task=>break match result {Ok(v)=>json!({"result":v}),Err(e)=>json!({"error":e})},
                        Some(event)=events.recv()=> match event {
                            RelayEvent::Stage(msg, secs) => {
                            last=msg;
                            if req["name"]=="connect_server" {deadline=end.min(tokio::time::Instant::now()+Duration::from_secs(secs));}
                            if req["progress"]==true {
                                let line=format!("{}\n",json!({"stage":msg}));
                                if write.write_all(line.as_bytes()).await.is_err(){break json!({"cancelled":true});}
                            }
                            },
                            RelayEvent::Approval { id, message, can_remember, decision } => {
                                approval = Some((id, decision));
                                let line = format!("{}\n", json!({"approvalId":id,"message":message,"canRemember":can_remember}));
                                if write.write_all(line.as_bytes()).await.is_err(){break json!({"cancelled":true});}
                            }
                        },
                    }
                };
                let method=req["name"].as_str().filter(|n|n.len()<=48 && n.bytes().all(|b|b.is_ascii_lowercase() || b==b'_')).unwrap_or("unknown");
                let status=if reply.get("cancelled").is_some() {"Отменено"} else if reply.get("error").is_some() || reply["result"]["exitCode"].as_i64().is_some_and(|c|c!=0) {"Ошибка"} else {"Выполнено"};
                let at=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
                {
                    let mut data=app.inner.lock().unwrap();
                    let server=reply["result"]["server"].as_str().or(req["args"]["server"].as_str())
                        .and_then(|id|Uuid::parse_str(id).ok());
                    let user=reply["result"]["user"].as_str();
                    data.mcp_history.push_front(json!({"at":at,"method":method,"status":status,"server":server,"user":user}));
                    data.mcp_history.truncate(200);
                    let _=profiles::write_json(&app.profiles_path.with_file_name("mcp-history.json"),&data.mcp_history,false);
                }
                app.changed();
                let _ = write.write_all(reply.to_string().as_bytes()).await;
            });
        }
    });
    Ok(())
}

fn enabled(app: &App) -> Result<(), String> {
    if app.inner.lock().unwrap().mcp_preferences.enabled
        && profiles::mcp_preferences(&app.profiles_path).is_ok_and(|prefs| prefs.enabled)
    {
        Ok(())
    } else {
        Err("MCP выключен в SSHnesh.".into())
    }
}

struct Approval<'a>(&'a App, String);
impl Drop for Approval<'_> {
    fn drop(&mut self) {
        let mut data = self.0.inner.lock().unwrap();
        data.mcp_approvals.remove(&self.1);
        data.mcp_secrets.remove(&self.1);
        drop(data);
        let _ = self.0.handle.emit("mcp-request-closed", &self.1);
    }
}
async fn confirm(app: &App, message: String) -> Result<(), String> {
    request(app, message, "approve", false).await.map(|_| ())
}
async fn request(app: &App, message: String, kind: &str, can_remember: bool) -> Result<ApprovalChoice, String> {
    if CHAT_APPROVALS.try_with(|enabled| *enabled).unwrap_or(false) {
        stage("Ожидается подтверждение в чате MCP", 90);
        let (decision, reply) = oneshot::channel();
        let event = RelayEvent::Approval { id: Uuid::new_v4(), message, can_remember, decision };
        RELAY.with(|tx| tx.send(event)).map_err(|_| "Клиент MCP отключился.")?;
        return match tokio::time::timeout(Duration::from_secs(90), reply).await {
            Ok(Ok(choice)) => approval_result(app, choice, can_remember, "Запрос MCP отклонён в чате."),
            Ok(Err(_)) => Err("Клиент MCP отключился.".into()),
            Err(_) => Err("Время подтверждения в чате истекло.".into()),
        };
    }
    stage("Ожидается подтверждение в SSHnesh",90);
    let id = Uuid::new_v4().to_string();
    let (tx, rx) = oneshot::channel();
    app.inner
        .lock()
        .unwrap()
        .mcp_approvals
        .insert(id.clone(), tx);
    let _guard = Approval(app, id.clone());
    if let Some(window) = app.handle.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
    app.handle
        .emit(
            "mcp-request",
            json!({"id":id,"message":message,"kind":kind,"canRemember":can_remember}),
        )
        .map_err(|e| e.to_string())?;
    let decision = if kind == "script" {
        tokio::time::timeout(Duration::from_secs(90), rx).await
            .map_err(|_| "Время подтверждения запуска истекло.")?
    } else { rx.await };
    approval_result(app, decision.unwrap_or(ApprovalChoice::Deny), can_remember, "Пользователь отклонил запрос MCP.")
}

fn approval_result(app: &App, decision: ApprovalChoice, can_remember: bool, declined: &str) -> Result<ApprovalChoice, String> {
    if decision == ApprovalChoice::Deny || (decision == ApprovalChoice::Remember && !can_remember) {
        return Err(declined.into());
    }
    enabled(app)?;
    Ok(decision)
}

async fn secret(app: &App, message: String) -> Result<Zeroizing<String>, String> {
    stage("Ожидается ввод пароля в SSHnesh",100);
    let id = random_id();
    let (tx, rx) = oneshot::channel();
    app.inner.lock().unwrap().mcp_secrets.insert(id.clone(), tx);
    let _guard = Approval(app, id.clone());
    if let Some(window) = app.handle.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
    app.handle
        .emit(
            "mcp-request",
            json!({"id":id,"message":message,"kind":"secret"}),
        )
        .map_err(|e| e.to_string())?;
    let value = tokio::time::timeout(Duration::from_secs(110),rx).await
        .map_err(|_|"Истекло время ожидания ввода в окне SSHnesh.")?
        .map_err(|_|"Окно ввода SSHnesh закрылось до получения ответа.")?
        .ok_or("Пользователь отменил ввод в SSHnesh.")?;
    enabled(app)?;
    Ok(value)
}

fn logins(host: &Value) -> Vec<Value> {
    let mut list = vec![json!({"id":"default","loginPort":host["loginPort"],"user":host["username"],"sudo":host["sudo"]==true})];
    if let Some(items) = host["logins"].as_array() {
        list.extend(
            items
                .iter()
                .map(|l| json!({"id":l["loginId"],"loginPort":l["loginPort"],"user":l["username"],"sudo":l["sudo"]==true})),
        );
    }
    list
}

fn check_access(app: &App, name: &str, mode: OperationAccess, epoch: u64) -> Result<(), String> {
    let data = app.inner.lock().unwrap();
    check_access_locked(app, &data, name, mode, epoch)
}

fn check_access_locked(app: &App, data: &Inner, name: &str, mode: OperationAccess, epoch: u64) -> Result<(), String> {
    if data.grant_epoch != epoch || !data.mcp_preferences.enabled
        || mcp::operation_access(&app.profiles_path, name)? != mode
    {
        return Err("Доступ MCP изменился во время запроса. Повторите операцию.".into());
    }
    Ok(())
}

async fn approve_operation(
    app: &App, name: &str, mode: OperationAccess, epoch: u64, scope: &str, args: &Value,
) -> Result<(), String> {
    check_access(app, name, mode, epoch)?;
    if mode == OperationAccess::Confirm {
        let label = mcp::operation(name).ok_or("Неизвестная операция MCP.")?.label;
        let details = if args.as_object().is_some_and(|obj| !obj.is_empty()) {
            format!("\nПараметры:\n{}", serde_json::to_string_pretty(args).unwrap_or_default())
        } else { String::new() };
        confirm(app, format!("Разрешить MCP операцию «{label}»?{scope}{details}")).await?;
        check_access(app, name, mode, epoch)?;
    }
    Ok(())
}

async fn operate(app: &App, req: &Value) -> Result<Value, String> {
    enabled(app)?;
    let name = req["name"].as_str().ok_or("Укажите действие.")?;
    let mode = mcp::operation_access(&app.profiles_path, name)?;
    let args = &req["args"];
    let script = if name == "run_script" {
        if args["server"].as_str().is_none_or(str::is_empty) || args["login"].as_str().is_none_or(str::is_empty) {
            return Err("Укажите сервер и сохранённую учётку для запуска.".into());
        }
        Some(Script::parse(args)?)
    } else { None };
    let thread = req["thread"].as_str().and_then(|id|Uuid::parse_str(id).ok());
    stage("Подготовка сохранённой учётки",30);
    let epoch=app.inner.lock().unwrap().grant_epoch;
    let state = app.snapshot();
    if name == "request_unlock" {
        check_access(app, name, mode, epoch)?;
        if state["sync"]["unlocked"] == true {
            return Ok(json!({"unlocked":true}));
        }
        if state["sync"]["cached"] != true {
            return Err("На устройстве пока нет сохранённого хранилища.".into());
        }
        let master = if state["sync"]["remembered"] == true {
            if mode == OperationAccess::Confirm {
                confirm(app, "Открыть хранилище SSHnesh ключом этого устройства по запросу MCP?".into()).await?;
            }
            Zeroizing::new(String::new())
        } else {
            secret(app, "Мастер-пароль хранилища SSHnesh".into()).await?
        };
        check_access(app, name, mode, epoch)?;
        crate::cloud::load_checked(app, "unlock", master, json!({}), |data| {
            check_access_locked(app, data, name, mode, epoch)
        }).await?;
        return Ok(json!({"unlocked":true}));
    }
    let mut hosts = state["hosts"]
        .as_array()
        .ok_or("Серверы недоступны.")?
        .clone();
    if state["sync"]["unlocked"] != true {
        let d = app.inner.lock().unwrap();
        for grant in d
            .mcp_connections
            .values()
            .filter(|g| Some(g.client.as_str()) == req["client"].as_str() && g.thread == thread && !g.conn.is_closed())
        {
            if !hosts.iter().any(|h| h["id"] == grant.card["id"]) {
                hosts.push(grant.card.clone());
            }
        }
    }
    if matches!(name, "list_servers" | "active_server") {
        approve_operation(app, name, mode, epoch, "", args).await?;
    }
    if name == "list_servers" {
        if hosts.is_empty() && state["sync"]["cached"] == true && state["sync"]["unlocked"] != true
        {
            return Err(
                "Хранилище закрыто. Вызовите request_unlock и повторите list_servers.".into(),
            );
        }
        return Ok(json!(hosts
            .iter()
            .map(|h| json!({"id":h["id"],"label":h["label"],"logins":logins(h)}))
            .collect::<Vec<_>>()));
    }
    if name=="active_server" && args["server"].is_null() && active::read(&app.profiles_path).is_err() {
        let d=app.inner.lock().unwrap();
        let mut grants=d.mcp_connections.values().filter(|g|!g.conn.is_closed() && g.thread==thread &&
            (thread.is_some() || req["client"].as_str()==Some(g.client.as_str())));
        if let Some(g)=grants.next() {
            if grants.next().is_none() {
                return Ok(json!({"id":g.card["id"],"label":g.card["label"],"login":g.login,"port":g.port,"remoteDirectory":g.remote,"source":"mcp_connection","logins":logins(&g.card)}));
            }
        }
        let mut files=d.sessions.values().filter(|s|s.file_only && s.status=="ready");
        if active::read(&app.profiles_path).is_err() {
            if let Some(s)=files.next() {if files.next().is_none() {
                return Ok(json!({"id":s.host.id,"label":s.host.label,"login":s.host.username,"port":s.host.port,"source":"sftp_session"}));
            }}
        }
    }
    let current;
    let server = if let Some(id) = args["server"].as_str() {
        id
    } else {
        current = active::read(&app.profiles_path)
            .map_err(|_| "Выберите сервер из list_servers и укажите его id.")?;
        if !hosts.iter().any(|h| {
            h["id"] == current.id && h["host"] == current.host
                && (h["port"] == current.port || h["loginPort"] == current.port
                    || h["logins"].as_array().is_some_and(|logins|logins.iter().any(|l|l["loginPort"] == current.port)))
        }) {
            return Err("Адрес активного сервера изменился.".into());
        }
        &current.id
    };
    let mut found = hosts
        .iter()
        .filter(|h| h["id"] == server || h["label"] == server);
    let card = found
        .next()
        .ok_or("Сервер не найден. Проверьте list_servers или откройте хранилище SSHnesh.")?;
    if found.next().is_some() {
        return Err("Укажите уникальный id сервера.".into());
    }
    if name == "active_server" {
        return Ok(json!({"id":card["id"],"label":card["label"],"logins":logins(card)}));
    }
    let mut host: Host =
        serde_json::from_value(card.clone()).map_err(|_| "Некорректный сервер.")?;
    let choices = logins(card);
    let id = args["login"].as_str().unwrap_or("default");
    let mut matches = choices.iter().filter(|l| l["id"] == id || l["user"] == id);
    let transient = json!({"id":"temporary-root","user":"root"});
    let login = matches
        .next()
        .or_else(|| (id == "root").then_some(&transient))
        .ok_or("Выберите вход из list_servers.")?;
    if matches.next().is_some() {
        return Err("Имя неоднозначно. Укажите id входа.".into());
    }
    let saved = login["id"].as_str().filter(|s| *s != "default");
    if saved == Some("temporary-root") {
        host.username = "root".into();
        host.auth = "prompt".into();
        host.key_id = None;
    } else if let Some(id) = saved {
        let l = card["logins"]
            .as_array()
            .and_then(|a| a.iter().find(|l| l["loginId"] == id))
            .ok_or("Вход удалён.")?;
        host.username = l["username"].as_str().unwrap_or("").into();
        host.auth = l["auth"].as_str().unwrap_or("").into();
        host.key_id = l["keyId"].as_str().map(str::to_owned);
    }
    let server_port = host.port;
    if saved != Some("temporary-root") {
        let port = if saved.is_none() { &card["loginPort"] } else { &login["loginPort"] };
        if let Some(port)=port.as_u64() { host.port=u16::try_from(port).ok().filter(|p|*p>0).ok_or("Недопустимый порт учётки.")?; }
    }
    let client = req["client"]
        .as_str()
        .filter(|s| Uuid::parse_str(s).is_ok())
        .ok_or("Обновите MCP-клиент SSHnesh.")?;
    let known_root = host.username == "root" || card["rootUsers"].as_array().is_some_and(|users| users.iter().any(|u| u.as_str()==Some(host.username.as_str())));
    let cache_id = json!([
        client, thread.map(|t|t.to_string()),
        host.id,
        host.host,
        host.port,
        host.username,
        host.auth,
        host.key_id,
        saved,
        login["sudo"]==true, known_root
    ])
    .to_string();
    let target = format!("\nСервер: {}\nПодключение: {}", host.label, host.target());
    let restart_scope = args["service"].as_str().filter(|_| name == "connect_server"
        && mcp::operation_access(&app.profiles_path, "restart_service") == Ok(OperationAccess::Allow));
    if matches!(name, "connect_server" | "disconnect_server") {
        if let Some(unit) = restart_scope {
            mcp::diagnostic("restart_service", &json!({"unit":unit}))?;
        }
        approve_operation(app, name, mode, epoch, &target, args).await?;
    }
    if name == "disconnect_server" {
        let released = app
            .inner
            .lock()
            .unwrap()
            .mcp_connections
            .remove(&cache_id)
            .is_some();
        return Ok(json!({"released":released}));
    }
    let transfer = matches!(name, "sftp_upload" | "sftp_download" | "update_site_file" | "update_file");
    let paths = if transfer {
        Some(transfer_paths(args)?)
    } else {
        None
    };
    let mut command = if transfer
        || matches!(
            name,
            "check_site_config" | "connect_server" | "deploy_preflight" | "install_release" | "list_remote_files" | "run_script"
        ) {
        String::new()
    } else {
        mcp::diagnostic(name, args)?
    };
    let cached = app
        .inner
        .lock()
        .unwrap()
        .mcp_connections
        .get(&cache_id)
        .filter(|g| !g.conn.is_closed())
        .cloned();
    if name == "restart_service" && mode == OperationAccess::Allow
        && !cached.as_ref().is_some_and(|g| g.restart_approved && g.service.as_deref() == args["unit"].as_str())
    {
        return Err("Для перезапуска без подтверждения подключитесь через connect_server с параметром service и подтвердите эту службу в SSHnesh.".into());
    }
    let reusing = cached.is_some();
    let mut grant = if let Some(g) = cached {
        if args["localDirectory"]
            .as_str()
            .is_some_and(|s| Path::new(s).canonicalize().ok().as_ref() != Some(&g.local))
            || args["remoteDirectory"]
                .as_str()
                .is_some_and(|s| remote_dir(s) != g.remote && remote_dir(s) != g.requested_remote)
            || args["service"]
                .as_str()
                .is_some_and(|s| Some(s) != g.service.as_deref())
        {
            return Err("Для смены папки или службы завершите сессию через disconnect_server и подключитесь снова.".into());
        }
        g
    } else {
        let local = if let Some(s) = args["localDirectory"].as_str() {
            PathBuf::from(s)
        } else if let Some((path, _)) = paths {
            path.parent().ok_or("Укажите папку.")?.to_owned()
        } else {
            app.handle
                .path()
                .document_dir()
                .map_err(|e| e.to_string())?
        };
        if !local.is_absolute() || local.to_string_lossy().starts_with(r"\") {
            return Err("Укажите папку на локальном диске.".into());
        }
        let local = local
            .canonicalize()
            .map_err(|_| "Локальная папка не найдена. Укажите localDirectory при подключении.")?;
        if !local.is_dir() || local.parent().is_none() {
            return Err("Выберите локальную папку проекта.".into());
        }
        let mut remote = remote_dir(args["remoteDirectory"]
            .as_str()
            .or_else(|| paths.and_then(|(_, p)| p.rsplit_once('/').map(|(dir,_)|if dir.is_empty(){"/"}else{dir})))
            .unwrap_or("."))
            .to_owned();
        let requested_remote=remote.clone();
        if remote != "."
            && (!remote.starts_with('/')
                || remote.split('/').any(|s| s == ".." || s == ".")
                || remote.chars().any(char::is_control))
        {
            return Err("Укажите абсолютный путь к папке проекта на сервере.".into());
        }
        let service = args["service"]
            .as_str()
            .or_else(|| {
                (name == "restart_service")
                    .then(|| args["unit"].as_str())
                    .flatten()
            })
            .map(str::to_owned);
        if let Some(unit) = &service {
            mcp::diagnostic("restart_service", &json!({"unit":unit}))?;
        }
        let infer_project = service.is_some() && args["remoteDirectory"].is_null() && remote == ".";
        stage("Соединение с SSH-сервером и аутентификация",30);
        let conn = connection(app, &host, server_port, saved, card["cloud"] == true).await?;
        if infer_project {
            let located =
                release_operation(&conn, "locate", ".", service.as_deref().unwrap(), &[]).await?;
            remote = located["workingDirectory"]
                .as_str()
                .filter(|s| s.starts_with('/') && *s != "/")
                .ok_or("Служба не указала рабочую папку. Укажите remoteDirectory.")?
                .to_owned();
        }
        if name=="connect_server" || matches!(name,"list_remote_files"|"deploy_preflight"|"sftp_upload"|"sftp_download"|"update_site_file") {
            stage("Проверка каталога через SFTP",25);
            let ftp=ssh::sftp(&conn).await?;
            let home=ftp.canonicalize(".").await.map_err(|e|format!("SFTP: не удалось определить домашний каталог: {e}"))?;
            let selected=if remote=="." {home.as_str()} else {remote.as_str()};
            let dir=ftp.canonicalize(selected).await.map_err(|e|format!("Каталог {selected} недоступен через SFTP. Домашний каталог этой учётки: {home}. {e}"))?;
            ftp.read_dir(&dir).await.map_err(|e|format!("Не удалось открыть каталог {dir} через SFTP. Домашний каталог этой учётки: {home}. {e}"))?;
            remote=remote_dir(&dir).to_owned();
        }
        Grant {
            requested_remote, login:host.username.clone(), port:host.port,
            card: card.clone(),
            conn,
            client: client.to_owned(),
            thread,
            local,
            remote,
            service,
            restart_approved: false,
            script_approvals: Default::default(),
        }
    };
    if let Some(unit) = restart_scope.filter(|_| !grant.restart_approved) {
        confirm(app, format!("Разрешить MCP перезапуск службы?{target}\nСлужба: {unit}\nПерезапуск этой службы без дополнительных запросов до разрыва подключения.")).await?;
        check_access(app, name, mode, epoch)?;
        check_access(app, "restart_service", OperationAccess::Allow, epoch)?;
        grant.restart_approved = true;
    }
    let reuse_scripts = name == "connect_server" && args["useSavedScripts"] == true;
    if reuse_scripts && !known_root && login["sudo"] != true
        && mcp::operation_access(&app.profiles_path, "run_script") == Ok(OperationAccess::Confirm)
    {
        let scope = saved_script_scope(&host, login["id"].as_str().unwrap_or_default(), &grant.remote, &grant.conn);
        let rules: Vec<_> = ScriptApproval::read(&app.profiles_path).map_err(|e| e.to_string())?
            .into_iter().filter(|rule| rule.scope == scope).collect();
        if !rules.is_empty() {
            let list = rules.iter().map(|rule| rule.script.display_command(&scope.directory))
                .collect::<Vec<_>>().join("\n");
            confirm(app, format!("Использовать сохранённые команды до отключения?{target}\n\n{list}")).await?;
            check_access(app, name, mode, epoch)?;
            check_access(app, "run_script", OperationAccess::Confirm, epoch)?;
            grant.script_approvals.extend(rules.into_iter().map(|rule| rule.id));
        }
    }
    enabled(app)?;
    let latest = app.snapshot();
    let unchanged = latest["hosts"]
        .as_array()
        .and_then(|hs| hs.iter().find(|h| h["id"] == card["id"]))
        .is_some_and(|h| {
            if h["host"] != card["host"] || h["port"] != card["port"] { return false; }
            let fields=["username","auth","keyId","sudo","loginPort"];
            if let Some(id)=saved.filter(|id|*id!="temporary-root") {
                let find=|v:&Value| v["logins"].as_array().and_then(|items|items.iter().find(|l|l["loginId"]==id)).cloned();
                match (find(h),find(card)) {
                    (Some(a),Some(b))=>fields.iter().all(|f|a[*f]==b[*f]),
                    _=>false,
                }
            } else { fields.iter().all(|f| h[*f] == card[*f]) }
        });
    let active_grant = app
        .inner
        .lock()
        .unwrap()
        .mcp_connections
        .get(&cache_id)
        .is_some_and(|g| Arc::ptr_eq(&g.conn, &grant.conn));
    let background_lock=state["sync"]["unlocked"]==true && latest["sync"]["unlocked"]!=true
        && (card["cloud"]==true || saved.is_some())
        && latest["hosts"].as_array().into_iter().flatten().filter(|h|h["id"]==card["id"]).all(|h|h["host"]==card["host"] && h["port"]==card["port"]);
    if !unchanged && !background_lock && !(latest["sync"]["unlocked"] != true && active_grant) {
        return Err("Вход изменился во время запроса. Выберите сервер заново.".into());
    }
    {
        let mut d = app.inner.lock().unwrap();
        d.mcp_connections.retain(|_, g| !g.conn.is_closed());
        if d.mcp_connections.len() >= 16 && !d.mcp_connections.contains_key(&cache_id) {
            return Err("Закройте лишнее MCP-подключение.".into());
        }
        if !d.mcp_preferences.enabled || epoch!=d.grant_epoch
            || (reusing
                && !d
                    .mcp_connections
                    .get(&cache_id)
                    .is_some_and(|g| Arc::ptr_eq(&g.conn, &grant.conn)))
        {
            return Err("Разрешение на сессию отозвано.".into());
        }
        if !reusing || restart_scope.is_some() || reuse_scripts {
            if let Some(current) = d.mcp_connections.get(&cache_id).filter(|g| Arc::ptr_eq(&g.conn, &grant.conn)) {
                grant.script_approvals.extend(current.script_approvals.iter().cloned());
                grant.restart_approved |= current.restart_approved;
            }
            d.mcp_connections.insert(cache_id.clone(), grant.clone());
        }
    }
    if !matches!(name, "connect_server" | "run_script") {
        let mut scope = target;
        if matches!(name,"sftp_upload"|"sftp_download"|"update_file"|"update_site_file"|"install_release"|"deploy_preflight"|"list_remote_files") {
            scope.push_str(&format!("\nКаталог на сервере: {}",grant.remote));
            if let Some(service) = &grant.service { scope.push_str(&format!("\nСлужба: {service}")); }
        }
        approve_operation(app, name, mode, epoch, &scope, args).await?;
    }
    let mut result = if let Some((script, request_id)) = script {
            run_script(app, &grant, &cache_id, epoch, &host, login, script, request_id, mode).await?
    } else if name == "connect_server" {
        json!({"connected":true,"localDirectory":display_directory(&grant.local),"remoteDirectory":grant.remote,"service":grant.service})
    } else if name=="check_site_config" {
        let cmd=match args["elevation"].as_str() {
            None if login["sudo"]==true && !known_root=>"/usr/bin/sudo -n -- /usr/sbin/apache2ctl configtest",
            None|Some("none")=>"/usr/sbin/apache2ctl configtest",
            Some("sudo") if host.username=="root"=>"/usr/sbin/apache2ctl configtest",
            Some("sudo")=>"/usr/bin/sudo -n -- /usr/sbin/apache2ctl configtest",
            _=>return Err("elevation: none или sudo.".into()),
        };
        let secret=if cmd.starts_with("/usr/bin/sudo") { saved_sudo_password(app,&host,server_port,saved) } else { None };
        if let Some(password)=secret {
            sudo_operation(&grant.conn,&host.username,password,SudoOperation::CheckApache,|| Ok(())).await?
        } else {
            mcp::run(&grant.conn,cmd.to_owned(),None).await?
        }
    } else if name == "list_remote_files" {
        project_listing(&grant, args["directory"].as_str()).await?
    } else if name=="deploy_preflight" && grant.service.is_none() {
        use russh_sftp::protocol::{FileAttributes,OpenFlags};
        let ftp=Arc::new(ssh::sftp(&grant.conn).await?);
        let dir=ftp.canonicalize(&grant.remote).await.map_err(|e|format!("SFTP: не удалось открыть каталог: {e}"))?;
        let probe=format!("{}/.sshnesh-write-test-{}",dir.trim_end_matches('/'),random_id());
        let access=ftp.open_with_flags_and_attributes(probe.clone(),OpenFlags::WRITE|OpenFlags::CREATE|OpenFlags::EXCLUDE,FileAttributes{permissions:Some(0o600),..Default::default()}).await;
        let reasons=match access {
            Ok(mut file)=>{
                let mut cleanup=StagedUpload(ftp.clone(),Some(probe.clone()));
                file.shutdown().await.map_err(|e|e.to_string())?;
                ftp.remove_file(probe).await.map_err(|e|format!("Не удалось удалить тестовый файл: {e}"))?;
                cleanup.1.take();
                vec![]
            }
            Err(e)=>vec![format!("SFTP: не удалось создать файл в {dir}: {e}")],
        };
        json!({"mode":"website","ready":reasons.is_empty(),"writable":reasons.is_empty(),"projectDirectory":dir,"service":null,"reasons":reasons})
    } else if matches!(name, "deploy_preflight" | "install_release") {
        let unit = grant
            .service
            .as_deref()
            .ok_or("Подключитесь с названием службы в параметре service.")?;
        if name == "deploy_preflight" {
            release_operation(&grant.conn, "preflight", &grant.remote, unit, &[]).await?
        } else {
            release_operation(
                &grant.conn,
                "install",
                &grant.remote,
                unit,
                &[
                    args["archivePath"].as_str().ok_or("Укажите archivePath.")?,
                    args["sha256"].as_str().ok_or("Укажите SHA256.")?,
                ],
            )
            .await?
        }
    } else if let Some((local, remote)) = paths {
        let upload = name != "sftp_download";
        if let Some(unit) = grant.service.as_deref().filter(|_| upload) {
            let check =
                release_operation(&grant.conn, "preflight", &grant.remote, unit, &[]).await?;
            if check["ready"] != true {
                return Err(format!(
                    "Передача остановлена до загрузки. {}",
                    check["reasons"]
                ));
            }
        }
        let parent = local
            .parent()
            .ok_or("Укажите файл.")?
            .canonicalize()
            .map_err(|e| e.to_string())?;
        let file = parent.join(local.file_name().ok_or("Укажите имя файла.")?);
        if !parent.starts_with(&grant.local)
            || (upload
                && !file
                    .canonicalize()
                    .map_err(|e| e.to_string())?
                    .starts_with(&grant.local))
        {
            return Err("Файл вне локальной папки сессии.".into());
        }
        let ftp = Arc::new(ssh::sftp(&grant.conn).await?);
        let root = ftp
            .canonicalize(&grant.remote)
            .await
            .map_err(|e| e.to_string())?;
        let parent = remote.rsplit_once('/').ok_or("Укажите путь.")?.0;
        let dir = ftp
            .canonicalize(if parent.is_empty() { "/" } else { parent })
            .await
            .map_err(|e| e.to_string())?;
        if !Path::new(&dir).starts_with(Path::new(&root))
            || dir.contains('\\')
            || root.contains('\\')
            || (root != "/" && dir != root && !dir.starts_with(&(root + "/")))
        {
            return Err("Файл вне папки сервера для этой сессии.".into());
        }
        let path = format!(
            "{}/{}",
            dir.trim_end_matches('/'),
            remote.rsplit('/').next().unwrap()
        );
        if matches!(name,"update_file"|"update_site_file") {
            if name=="update_file" && !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-. +".contains(&b))
            {
                return Err("Недопустимый путь обновления.".into());
            }
            let f = tokio::fs::File::open(&file)
                .await
                .map_err(|e| e.to_string())?;
            if !f.metadata().await.map_err(|e| e.to_string())?.is_file() {
                return Err("Выберите обычный файл.".into());
            }
            let mut content = Vec::new();
            f.take(64 * 1024 * 1024 + 1)
                .read_to_end(&mut content)
                .await
                .map_err(|e| e.to_string())?;
            if content.len() > 64 * 1024 * 1024 {
                return Err("Максимальный размер файла — 64 МиБ.".into());
            }
            use sha2::{Digest, Sha256};
            let hash = format!("{:x}", Sha256::digest(&content));
            // Keep the previous contents on the approved device, outside the site's document root.
            let backup=grant.local.join(format!("sshnesh-backup-{}.bak",random_id()));
            let original=ftp.symlink_metadata(&path).await.map_err(|e|format!("SFTP: {e}"))?;
            if !original.file_type().is_file() || original.size.is_none_or(|n|n>64*1024*1024) {
                return Err("Для резервной копии нужен обычный файл до 64 МиБ.".into());
            }
            let mut reader=ftp.open(&path).await.map_err(|e|e.to_string())?.take(64*1024*1024+1);
            let mut previous=Vec::new();
            reader.read_to_end(&mut previous).await.map_err(|e|e.to_string())?;
            if previous.len()>64*1024*1024 {return Err("Исходный файл превышает 64 МиБ.".into());}
            let previous_hash=format!("{:x}",Sha256::digest(&previous));
            let tmp=tempfile::NamedTempFile::new_in(&grant.local).map_err(|e|e.to_string())?;
            {
                use std::io::Write;
                let mut writer=tmp.reopen().map_err(|e|e.to_string())?;
                writer.write_all(&previous).and_then(|_|writer.sync_all()).map_err(|e|e.to_string())?;
            }
            tmp.persist_noclobber(&backup).map_err(|e|e.to_string())?;
            let mut result=if name=="update_site_file" {
                replace_site_file(&grant,ftp,&path,&content,&original,&previous_hash).await
                    .map_err(|e|format!("{e}. Копия исходного файла: {}",display_directory(&backup)))?;
                json!({"updated":true,"sha256":hash})
            } else {
            command=format!("set -eu; dst='{path}'; test -f \"$dst\" && test -w \"$dst\" && test ! -L \"$dst\" || exit 1; tmp=$(mktemp -- \"$dst.sshnesh.XXXXXXXX\"); trap 'rm -f -- \"$tmp\"' EXIT; cat > \"$tmp\"; actual=$(sha256sum < \"$tmp\"); test \"${{actual%% *}}\" = '{hash}'; cp --attributes-only --preserve=all -- \"$dst\" \"$tmp\"; test \"$(stat -c '%u:%g:%a' -- \"$dst\")\" = \"$(stat -c '%u:%g:%a' -- \"$tmp\")\"; before=$(sha256sum < \"$dst\"); test \"${{before%% *}}\" = '{previous_hash}' || exit 75; mv -fT -- \"$tmp\" \"$dst\"");
            mcp::run(&grant.conn, command, Some(std::io::Cursor::new(content))).await
                .map_err(|e|format!("{e}. Копия исходного файла: {}",display_directory(&backup)))?

            };
            result["backupLocalPath"]=json!(display_directory(&backup));
            result["backupSha256"]=json!(previous_hash);
            result
        } else {
            let bytes = transfer_one(ftp, upload, &file, &path).await?;
            json!({"bytes":bytes})
        }
    } else {
        if name == "restart_service" && grant.service.is_some() && grant.service.as_deref() != args["unit"].as_str() {
            return Err("Служба не указана в разрешении на подключение. Подключитесь снова с параметром service.".into());
        }
        if name == "restart_service" {
            let unit=args["unit"].as_str().ok_or("Укажите службу.")?;
            let before_restart = || {
                let data = app.inner.lock().unwrap();
                check_access_locked(app, &data, name, mode, epoch)?;
                let current = data.mcp_connections.get(&cache_id).is_some_and(|g| {
                    Arc::ptr_eq(&g.conn, &grant.conn) && !g.conn.is_closed()
                        && (mode != OperationAccess::Allow || (g.restart_approved && g.service.as_deref() == Some(unit)))
                });
                if !current {
                    return Err("Подключение изменилось или разрешение на перезапуск отозвано.".into());
                }
                Ok(())
            };
            let password=if !known_root && login["sudo"]==true {saved_sudo_password(app,&host,server_port,saved)} else {None};
            if let Some(password)=password {
                let reply=sudo_operation(&grant.conn,&host.username,password,SudoOperation::Restart(unit),before_restart).await?;
                if reply["exitCode"]!=0 {return Err("Сервер отклонил перезапуск службы через sudo.".into());}
                release_operation(&grant.conn,"verify_restart",&grant.remote,unit,&[]).await?
            } else {
                release_operation_checked(&grant.conn,"restart",&grant.remote,unit,&[],before_restart).await?
            }
        } else {
            mcp::run(&grant.conn, command, None).await?
        }
    };
    result["server"] = card["id"].clone();
    result["user"] = json!(host.username);
    Ok(result)
}

fn script_fingerprint(data: &Inner, host: &Host) -> String {
    data.trusted.get(&Host::system_endpoint(&host.host, host.port))
        .or_else(|| data.host_keys.get(&(host.host.clone(), host.port)))
        .cloned().unwrap_or_default()
}

fn saved_script_scope(host: &Host, login: &str, directory: &str, connection: &Connection) -> ScriptScope {
    ScriptScope {
        server: host.id.clone(),
        target: host.target(),
        login: login.to_owned(),
        fingerprint: connection.fingerprint().to_owned(),
        directory: directory.to_owned(),
    }
}

async fn run_script(
    app: &App, grant: &Grant, cache_id: &str, epoch: u64, host: &Host,
    login: &Value, script: Script, request_id: Uuid, mode: OperationAccess,
) -> Result<Value, String> {
    let login_id = login["id"].as_str().filter(|id| *id != "temporary-root")
        .ok_or("Для запуска нужна сохранённая учётка SSH.")?;
    if app.inner.lock().unwrap().mcp_script_requests.contains(&request_id) {
        return Err("Запрос с таким requestId уже отправлялся. Проверьте результат на сервере.".into());
    }
    stage("Проверка файла скрипта", 30);
    let info = mcp::run(&grant.conn, script.command("inspect", &grant.remote, "", ""), None).await?;
    if info["exitCode"] != 0 {
        return Err(format!("Не удалось проверить файл скрипта: {}", info["stderr"].as_str().unwrap_or("")));
    }
    let info: Value = serde_json::from_str(info["stdout"].as_str().unwrap_or(""))
        .map_err(|_| "Сервер не подтвердил файл скрипта.")?;
    let sha256 = info["sha256"].as_str().filter(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("Сервер не вернул SHA-256 скрипта.")?;
    let uid = info["uid"].as_u64().and_then(|id| u32::try_from(id).ok()).ok_or("Сервер не подтвердил UID.")?;
    let directory = info["directory"].as_str().filter(|dir| dir.starts_with('/') && !dir.chars().any(char::is_control))
        .ok_or("Сервер не подтвердил рабочую папку.")?;
    let scope = saved_script_scope(host, login_id, directory, &grant.conn);
    let can_remember = uid > 0 && login["sudo"] != true && !scope.fingerprint.is_empty()
        && info["sealedScript"] == true;
    let matching = |rule: &ScriptApproval| {
        rule.scope == scope && rule.uid == uid && rule.sha256 == sha256 && rule.script == script
    };
    let approved = if mode == OperationAccess::Confirm && can_remember {
        ScriptApproval::read(&app.profiles_path).map_err(|e| e.to_string())?
            .into_iter().find(|rule| matching(rule) && grant.script_approvals.contains(&rule.id))
    } else { None };
    let message = format!("Запустить на «{}» под {}?\n\n{}",
        host.label, host.target(), script.display_command(directory));
    let remember = if mode == OperationAccess::Confirm && approved.is_none() {
        request(app, message, "script", can_remember).await? == ApprovalChoice::Remember
    } else { false };
    let action = if remember || approved.is_some() { "run-approved" } else { "run" };
    let command = script.command(action, directory, sha256, &uid.to_string());
    let result = mcp::run_checked(&grant.conn, command, Some(std::io::Cursor::new(Vec::new())), || {
        enabled(app)?;
        let latest = app.snapshot();
        let unchanged = latest["hosts"].as_array().into_iter().flatten().any(|card| {
            card["id"] == grant.card["id"] && card["host"] == grant.card["host"]
                && card["port"] == grant.card["port"]
                && logins(card).iter().any(|entry| entry["id"] == login_id && entry == login)
        });
        let mut data = app.inner.lock().unwrap();
        let current = data.mcp_connections.get(cache_id).is_some_and(|g| Arc::ptr_eq(&g.conn, &grant.conn)
            && approved.as_ref().is_none_or(|rule| g.script_approvals.contains(&rule.id)));
        if !data.mcp_preferences.enabled || epoch != data.grant_epoch || !current || !unchanged || grant.conn.is_closed()
            || mcp::operation_access(&app.profiles_path, "run_script") != Ok(mode)
            || script_fingerprint(&data, host) != scope.fingerprint
        {
            return Err("Доступ отозван или SSH-соединение изменилось. Запуск отменён.".into());
        }
        if data.mcp_script_requests.contains(&request_id) {
            return Err("Запрос с таким requestId уже отправлялся. Проверьте результат на сервере.".into());
        }
        if data.mcp_script_requests.len() >= 4096 {
            return Err("Достигнут предел запросов на запуск. Перезапустите SSHnesh.".into());
        }
        if approved.is_some() || remember {
            let mut rules = ScriptApproval::read(&app.profiles_path).map_err(|e| e.to_string())?;
            if let Some(approved) = &approved {
                if !rules.iter().any(|rule| rule.id == approved.id && matching(rule)) {
                    return Err("Разрешение на скрипт отозвано.".into());
                }
            }
            if remember {
                let id = if let Some(rule) = rules.iter().find(|rule| matching(rule)) {
                    rule.id.clone()
                } else {
                    if rules.len() >= 64 {
                        return Err("Удалите одно из сохранённых разрешений в настройках MCP.".into());
                    }
                    let id = random_id();
                    rules.push(ScriptApproval { id: id.clone(), label: host.label.clone(), scope: scope.clone(),
                        uid, sha256: sha256.to_owned(), script: script.clone() });
                    profiles::write_json(&ScriptApproval::file(&app.profiles_path), &rules, true)
                        .map_err(|e| format!("Не удалось сохранить разрешение: {e}"))?;
                    id
                };
                data.mcp_script_approvals = rules;
                data.mcp_connections.get_mut(cache_id).unwrap().script_approvals.insert(id);
            }
        }
        data.mcp_script_requests.insert(request_id);
        stage("Запуск отправлен на сервер. Ожидается результат", 600);
        Ok(())
    }).await?;
    Ok(result)
}

fn saved_sudo_password(app:&App,host:&Host,server_port:u16,saved:Option<&str>)->Option<Zeroizing<String>> {
    if host.auth!="password" {return None;}
    let data=app.inner.lock().unwrap();
    let vault=data.cloud.as_ref()?;
    let entry=match saved {
        Some(id)=>vault.saved_entry(&host.id,&host.host,server_port,id).ok(),
        None=>vault.entry(&host.id),
    }?;
    if entry.host!=host.host || entry.username!=host.username ||
        entry.login_port.map_or(entry.port,|p|p.get())!=host.port {return None;}
    vault.password(&entry).ok()
}

enum SudoOperation<'a> { CheckApache, Restart(&'a str) }

// A password may only answer sudo's named-account challenge for one of these specific operations.
async fn sudo_operation(conn:&Connection,user:&str,password:Zeroizing<String>,operation:SudoOperation<'_>,
    before_exec: impl Fn() -> Result<(), String>,
)->Result<Value,String>{
    use russh::ChannelMsg;
    if password.contains(['\n','\r','\0']) {return Err("Пароль нельзя передать через строку ввода sudo.".into());}
    let mut channel=conn.channel_open_session().await.map_err(|e|e.to_string())?;
    let command=match operation {
        SudoOperation::CheckApache=>"/usr/sbin/apache2ctl configtest".to_owned(),
        SudoOperation::Restart(unit)=>{
            mcp::diagnostic("restart_service",&json!({"unit":unit}))?;
            format!("/usr/bin/systemctl restart {unit}")
        }
    };
    before_exec()?;
    channel.exec(true,format!("/usr/bin/sudo -S -p '[SSHnesh:%p]' -- {command}")).await.map_err(|e|e.to_string())?;
    
    let mut response=Vec::new();
    let mut sent=false;
    while let Some(message)=channel.wait().await {
        match message {
            ChannelMsg::ExtendedData{data,..} if !sent=>{
                if response.len()+data.len()>8192 {return Err("Неожиданный ответ sudo.".into());}
                response.extend_from_slice(&data);
                let text=String::from_utf8_lossy(&response);
                if let Some((_,challenge))=text.split_once("[SSHnesh:") {
                    if let Some((account,_))=challenge.split_once(']') {
                        if account!=user{return Err("sudo запрашивает пароль другой учётной записи.".into());}
                        before_exec()?;
                        let mut line=Zeroizing::new(password.as_bytes().to_vec());
                        line.push(b'\n');
                        channel.data(line.as_slice()).await.map_err(|e|e.to_string())?;
                        channel.eof().await.map_err(|e|e.to_string())?;
                        sent=true;
                    }
                }
            }
            ChannelMsg::ExitStatus{exit_status}=>return Ok(json!({"exitCode":exit_status,"stdout":"","stderr":if exit_status==0 {""} else {"Операция с sudo не выполнена."}})),
            ChannelMsg::Failure=>return Err("Сервер отклонил операцию sudo.".into()),
            _=>{}
        }
    }
    Err("Соединение закрыто до получения результата sudo.".into())
}

async fn connection(
    app: &App,
    host: &Host,
    server_port:u16,
    saved: Option<&str>,
    cloud: bool,
) -> Result<Connection, String> {
    enum Credential {
        Ready(SessionAuth),
        Prompt,
        Key(Zeroizing<String>, String, bool),
    }
    let (auth, print) = {
        let d = app.inner.lock().unwrap();
        let role = saved.map(|s| format!("login:{s}"));
        if let Some(c) = d
            .sessions
            .values()
            .filter(|s| {
                s.status == "ready"
                    && s.host.id == host.id
                    && s.host.host == host.host
                    && s.host.port == host.port
                    && s.host.username == host.username
                    && s.role == role
            })
            .find_map(|s| s.connection.clone().filter(|c| !c.is_closed()))
        {
            return Ok(c);
        }
        let print = d
            .trusted
            .get(&Host::system_endpoint(&host.host, host.port))
            .or_else(|| d.host_keys.get(&(host.host.clone(), host.port)))
            .cloned();
        let auth = match host.auth.as_str() {
            "prompt" => Credential::Prompt,
            "password" if !cloud && saved.is_none() => d
                .passwords
                .get(&host.id)
                .cloned()
                .map(|p| Credential::Ready(SessionAuth::Password(p)))
                .unwrap_or(Credential::Prompt),
            "password" => {
                let v = d
                    .cloud
                    .as_ref()
                    .ok_or("Откройте хранилище через request_unlock.")?;
                let e = if let Some(id) = saved {
                    v.saved_entry(&host.id, &host.host, server_port, id)?
                } else {
                    v.entry(&host.id).ok_or("Вход недоступен.")?
                };
                if let Ok(p) = v.password(&e) {
                    Credential::Ready(SessionAuth::Password(p))
                } else {
                    Credential::Prompt
                }
            }
            "agent" => Credential::Ready(SessionAuth::Agent),
            "key" => {
                let key = d
                    .cloud
                    .as_ref()
                    .and_then(|v| v.keys.get(host.key_id.as_deref()?))
                    .ok_or("Откройте хранилище через request_unlock.")?;
                Credential::Key(key.secret()?, key.public(), key.is_protected())
            }
            _ => return Err("Неизвестный способ входа.".into()),
        };
        (auth, print)
    };
    let auth = match auth {
        Credential::Ready(a) => a,
        Credential::Prompt => SessionAuth::Password(
            secret(
                app,
                format!(
                    "Пароль SSH для {}. Пароль останется в SSHnesh.",
                    host.target()
                ),
            )
            .await?,
        ),
        Credential::Key(raw, public, protected) => {
            let phrase = if protected {
                Some(
                    secret(
                        app,
                        format!("Парольная фраза SSH-ключа для {}", host.target()),
                    )
                    .await?,
                )
            } else {
                None
            };
            let key = russh::keys::decode_secret_key(&raw, phrase.as_deref().map(String::as_str))
                .map_err(|_| "Не удалось открыть ключ.")?;
            let actual = key.public_key().to_openssh().map_err(|e| e.to_string())?;
            if !actual
                .split_whitespace()
                .take(2)
                .eq(public.split_whitespace().take(2))
            {
                return Err("Публичная часть ключа не совпала.".into());
            }
            SessionAuth::CloudKey(Box::new(key))
        }
    };
    stage("Соединение с SSH-сервером и аутентификация",30);
    let verifier_app = app.clone();
    let address = host.target();
    let endpoint = Host::system_endpoint(&host.host, host.port);
    let progress=RELAY.try_with(|tx|tx.clone()).ok();
    let verify = VerifyKey::new(move |actual, algorithm| {
        let (tx, rx) = oneshot::channel();
        if let Some(expected) = &print {
            let _ = tx.send(actual == *expected);
            return rx;
        }
        let (app, endpoint, address) = (verifier_app.clone(), endpoint.clone(), address.clone());
        if let Some(tx)=&progress {let _=tx.send(RelayEvent::Stage("Ожидается проверка ключа SSH-сервера в SSHnesh",90));}
        let progress=progress.clone();
        tauri::async_runtime::spawn(async move {
            let mut tx = tx;
            let accepted = tokio::select! {_=tx.closed()=>return,v=confirm(&app,format!("Первое подключение к {address}. Сверьте ключ сервера {algorithm}\n{actual}\nДоверять этому ключу?"))=>v.is_ok()};
            if !accepted {
                let _ = tx.send(false);
                return;
            }
            let mut d = app.inner.lock().unwrap();
            let mut pins = d.trusted.clone();
            let ok = pins.entry(endpoint).or_insert(actual.clone()) == &actual
                && profiles::write_json(
                    &app.profiles_path.with_file_name("trusted-hosts.json"),
                    &pins,
                    true,
                )
                .is_ok();
            if ok {
                d.trusted = pins;
            }
            if ok {if let Some(progress)=progress {let _=progress.send(RelayEvent::Stage("Аутентификация SSH",30));}}
            let _ = tx.send(ok);
        });
        rx
    });
    match auth {
        SessionAuth::Password(p) => {
            ssh::open(&host.host, host.port, &host.username, p, verify).await
        }
        SessionAuth::CloudKey(k) => {
            ssh::open_private_key(&host.host, host.port, &host.username, *k, verify).await
        }
        SessionAuth::Agent => ssh::open_agent(&host.host, host.port, &host.username, verify).await,
        _ => Err("Выберите сохранённый вход сервера.".into()),
    }
}

fn transfer_paths(args: &Value) -> Result<(&Path, &str), String> {
    let local = args["localPath"]
        .as_str()
        .ok_or("Укажите полный путь на устройстве.")?;
    let remote = args
        .get("remotePath")
        .or_else(|| args.get("path"))
        .unwrap_or(&Value::Null)
        .as_str()
        .ok_or("Укажите полный путь на сервере.")?;
    let safe = |s: &str| {
        !s.is_empty()
            && s.len() <= 4096
            && !s.chars().any(|c| {
                c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
    };
    if !safe(local)
        || !safe(remote)
        || !remote.starts_with('/')
        || remote.ends_with('/')
        || remote.split('/').any(|p| matches!(p, ".." | "."))
    {
        return Err("Укажите абсолютные пути к файлам.".into());
    }
    let path = Path::new(local);
    if !path.is_absolute()
        || path.file_name().is_none()
        || path.components().any(|p| p == Component::ParentDir)
    {
        return Err("Недопустимый локальный путь.".into());
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        if !matches!(path.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))
            || local[2..].contains(':')
        {
            return Err("Выберите файл на локальном диске.".into());
        }
        for c in path.components() {
            if let Component::Normal(s) = c {
                let s = s.to_string_lossy();
                let stem = s
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .trim_end()
                    .to_ascii_uppercase();
                if s.ends_with(['.', ' '])
                    || matches!(
                        stem.as_str(),
                        "CON" | "NUL" | "PRN" | "AUX" | "CONIN$" | "CONOUT$"
                    )
                    || stem
                        .strip_prefix("COM")
                        .or_else(|| stem.strip_prefix("LPT"))
                        .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
                {
                    return Err("Выберите обычный файл.".into());
                }
            }
        }
    }
    Ok((path, remote))
}

async fn replace_site_file(grant:&Grant,ftp:Arc<russh_sftp::client::SftpSession>,path:&str,
    content:&[u8],original:&russh_sftp::protocol::FileAttributes,expected:&str)->Result<(),String> {
    use russh_sftp::protocol::{FileAttributes,OpenFlags,Packet,StatusCode};
    use sha2::{Digest,Sha256};
    let mode=original.permissions.ok_or("SFTP не сообщил права файла.")?;
    if mode & 0o7000 != 0 {return Err("Специальные права файла не поддерживаются.".into());}
    let channel=grant.conn.channel_open_session().await.map_err(|e|e.to_string())?;
    channel.request_subsystem(true,"sftp").await.map_err(|e|e.to_string())?;
    let raw=russh_sftp::client::RawSftpSession::new(channel.into_stream());
    let extensions=raw.init().await.map_err(|e|e.to_string())?.extensions;
    let (parent,filename)=path.rsplit_once('/').ok_or("Укажите файл.")?;
    let tmp=format!("{parent}/.sshnesh-{}-{filename}",random_id());
    let err=|e:russh_sftp::client::error::Error|e.to_string();
    let mut dest=ftp.open_with_flags_and_attributes(tmp.clone(),OpenFlags::WRITE|OpenFlags::CREATE|OpenFlags::EXCLUDE,
        FileAttributes{permissions:Some(0o600),..Default::default()}).await.map_err(err)?;
    let mut cleanup=StagedUpload(ftp.clone(),Some(tmp.clone()));
    dest.write_all(content).await.map_err(|e|e.to_string())?;
    dest.shutdown().await.map_err(|e|e.to_string())?;
    let staged=ftp.metadata(&tmp).await.map_err(err)?;
    if original.uid.is_none() || original.gid.is_none() || staged.uid!=original.uid || staged.gid!=original.gid {
        return Err("Не удалось подтвердить сохранение владельца и группы файла.".into());
    }
    ftp.set_metadata(&tmp,FileAttributes{permissions:Some(mode & 0o777),..Default::default()}).await.map_err(err)?;
    let current=ftp.symlink_metadata(path).await.map_err(err)?;
    if !current.file_type().is_file() || current.permissions!=original.permissions || current.uid!=original.uid || current.gid!=original.gid ||
        !matches!(current.size,Some(n) if n<=64*1024*1024) {return Err("Исходный файл изменился.".into());}
    let mut bytes=Vec::new();
    ftp.open(path).await.map_err(err)?.take(64*1024*1024+1).read_to_end(&mut bytes).await.map_err(|e|e.to_string())?;
    if format!("{:x}",Sha256::digest(&bytes))!=expected {return Err("Содержимое файла изменилось. Обновите копию.".into());}
    if extensions.get("posix-rename@openssh.com").is_some_and(|v|v=="1") {
        let mut data=Vec::new();
        for name in [tmp.as_str(),path] {data.extend_from_slice(&(name.len() as u32).to_be_bytes());data.extend_from_slice(name.as_bytes());}
        match raw.extended("posix-rename@openssh.com",data).await.map_err(err)? {
            Packet::Status(status) if status.status_code==StatusCode::Ok=>{},
            Packet::Status(status)=>return Err(format!("SFTP: {}",status.error_message)),
            _=>return Err("Неожиданный ответ на замену файла.".into())
        }
    } else {
        ftp.rename(&tmp,path).await.map_err(|e|format!("SFTP-сервер отклонил замену файла: {e}"))?;
    }
    cleanup.1.take();
    Ok(())
}

struct StagedUpload(Arc<russh_sftp::client::SftpSession>, Option<String>);
impl Drop for StagedUpload {
    fn drop(&mut self) {
        if let Some(path) = self.1.take() {
            let ftp = self.0.clone();
            tauri::async_runtime::spawn(async move {
                let _ = ftp.remove_file(path).await;
            });
        }
    }
}
async fn transfer_one(
    ftp: Arc<russh_sftp::client::SftpSession>,
    upload: bool,
    local: &Path,
    remote: &str,
) -> Result<u64, String> {
    use russh_sftp::protocol::{FileAttributes, OpenFlags};
    let err = |e: std::io::Error| e.to_string();

    if upload {
        if !tokio::fs::symlink_metadata(local)
            .await
            .map_err(err)?
            .is_file()
        {
            return Err("Выберите обычный локальный файл.".into());
        }
        let mut source = tokio::fs::File::open(local).await.map_err(err)?;
        let tmp = format!(
            "{}/.sshnesh-{}",
            remote.rsplit_once('/').unwrap().0,
            random_id()
        );
        let attrs = FileAttributes {
            permissions: Some(0o600),
            ..Default::default()
        };
        let mut dest = ftp
            .open_with_flags_and_attributes(
                tmp.clone(),
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
                attrs,
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut staged = StagedUpload(ftp.clone(), Some(tmp.clone()));
        let bytes = tokio::io::copy(&mut source, &mut dest).await.map_err(err)?;
        dest.shutdown().await.map_err(err)?;
        ftp.rename(tmp, remote)
            .await
            .map_err(|e| format!("Не удалось сохранить файл без перезаписи: {e}"))?;
        staged.1.take();
        Ok(bytes)
    } else {
        if !ftp
            .symlink_metadata(remote)
            .await
            .map_err(|e| e.to_string())?
            .file_type()
            .is_file()
        {
            return Err("Выберите обычный файл на сервере.".into());
        }
        let mut source = ftp.open(remote).await.map_err(|e| e.to_string())?;
        let tmp = tempfile::NamedTempFile::new_in(local.parent().ok_or("Укажите папку.")?)
            .map_err(err)?;
        let mut dest = tokio::fs::File::from_std(tmp.reopen().map_err(err)?);
        let bytes = tokio::io::copy(&mut source, &mut dest).await.map_err(err)?;
        dest.sync_all().await.map_err(err)?;
        drop(dest);
        tmp.persist_noclobber(local)
            .map_err(|e| format!("Не удалось сохранить файл без перезаписи: {e}"))?;
        Ok(bytes)
    }
}
