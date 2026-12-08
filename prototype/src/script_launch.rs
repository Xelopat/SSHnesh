use serde_json::Value;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub(crate) struct Script {
    pub path: String,
    pub interpreter: String,
    pub args: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScriptScope {
    pub server: String,
    pub target: String,
    pub login: String,
    pub fingerprint: String,
    pub directory: String,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScriptApproval {
    pub id: String,
    pub label: String,
    pub scope: ScriptScope,
    pub uid: u32,
    pub sha256: String,
    pub script: Script,
}

impl ScriptApproval {
    pub fn file(profiles: &std::path::Path) -> std::path::PathBuf {
        profiles.with_file_name("mcp-script-approvals.json")
    }

    pub fn read(profiles: &std::path::Path) -> std::io::Result<Vec<Self>> {
        match std::fs::read(Self::file(profiles)) {
            Ok(data) => serde_json::from_slice(&data).map_err(std::io::Error::other),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }
}

impl Script {
    pub fn display_command(&self, directory: &str) -> String {
        let word = |text: &str| {
            if !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_-.:@=+".contains(&b)) {
                text.to_owned()
            } else {
                shell_word(text)
            }
        };
        let mut command = vec!["cd".to_owned(), word(directory), "&&".to_owned()];
        if self.interpreter != "direct" {
            command.extend([self.interpreter.clone(), "--".to_owned()]);
        }
        command.push(word(&self.path));
        command.extend(self.args.iter().map(|arg| word(arg)));
        command.join(" ")
    }

    pub fn parse(args: &Value) -> Result<(Self, Uuid), String> {
        let safe_text = |text: &str| {
            !text.chars().any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        };
        let path = args["path"].as_str().filter(|s| {
            s.len() <= 1024 && s.starts_with('/') && s[1..].split('/').all(|part| {
                !part.is_empty() && part != "." && part != ".."
            }) && safe_text(s)
        }).ok_or("Укажите абсолютный путь к файлу скрипта.")?;
        let interpreter = match args.get("interpreter") {
            Some(value) => value.as_str().ok_or("Укажите имя интерпретатора строкой.")?,
            None => "direct",
        };
        if !matches!(interpreter, "direct" | "bash" | "sh" | "python3") {
            return Err("Выберите интерпретатор direct, bash, sh или python3.".into());
        }
        let argv = if let Some(value) = args.get("args") {
            let values = value.as_array().ok_or("Аргументы должны быть массивом строк.")?;
            if values.len() > 32 { return Err("Максимум 32 аргумента.".into()); }
            values.iter().map(|value| {
                value.as_str().filter(|s| s.len() <= 1024 && safe_text(s)).map(str::to_owned)
                    .ok_or("Уберите управляющие символы или сократите аргумент.")
            }).collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        if argv.iter().map(String::len).sum::<usize>() > 2048 {
            return Err("Суммарная длина аргументов превышает 2048 байт.".into());
        }
        let id = args["requestId"].as_str().and_then(|id| Uuid::parse_str(id).ok())
            .filter(|id| !id.is_nil()).ok_or("Укажите уникальный UUID в requestId.")?;
        Ok((Self { path: path.into(), interpreter: interpreter.into(), args: argv }, id))
    }

    pub fn command(&self, action: &str, root: &str, hash: &str, uid: &str) -> String {
        let helper = include_str!("script_launch.py");
        let words = [helper, action, root, &self.path, &self.interpreter, hash, uid]
            .into_iter().chain(self.args.iter().map(String::as_str))
            .map(shell_word).collect::<Vec<_>>().join(" ");
        format!("/usr/bin/python3 -I -c {words}")
    }
}

pub(crate) fn shell_word(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}
