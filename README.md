# SSHnesh

SSH-клиент с SFTP для Windows, Linux и Android. На Windows и Linux встроенный MCP подключает Codex к SSHnesh; устанавливать Node.js для этого не нужно.

## Запуск

- **Windows:** распакуйте ZIP и запустите `sshnesh-preview.exe`. В локальной папке проекта актуальная сборка уже распакована в `dist/tauri-preview/native-win-x64`, куда указывает ярлык SSHnesh.
- **Linux:** установите пакет DEB и запустите SSHnesh.
- **Android:** установите APK для ARM64. SSH и SFTP доступны, MCP — только в настольной версии.

MCP выключен по умолчанию. В настройках SSHnesh включите **MCP · Доступ Codex** и скопируйте команду подключения. Учётка выбирается из списка входов сервера. Для проверки Apache учётка с пометкой sudo автоматически использует sudo.

[Инструкция по сборке и настройке](prototype/README.md).
