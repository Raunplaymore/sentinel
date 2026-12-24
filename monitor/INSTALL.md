# Sentinel 0.14.0 · macOS

Install the CLI and daemon first. The SwiftUI viewer is optional. Do not start a second LaunchAgent over a running development or stable service. Keep your current wheel, configuration and LaunchAgent before changing versions.

## New installation

Use macOS 14 or later with pipx and Python 3.11. Choose the Monitor ZIP matching the Mac architecture. Run the following from the extracted release directory. The Python dependencies are resolved by pipx. No checkout or Swift compiler is required.

```sh
shasum -a 256 -c SHA256SUMS
pipx install --python python3.11 ./sentinel_mac-0.14.0-py3-none-any.whl
~/.local/bin/sentinel --version
~/.local/bin/sentinel install
~/.local/bin/sentinel doctor --json
```

For the optional viewer, first quit both the installed Monitor and any development preview. macOS may reopen both at login if they were left running. Check that ~/Applications/Sentinel Monitor.app is unused, including symbolic links. Extract the ZIP into ~/Applications. The CLI uses the standard pipx bin directory ~/.local/bin. The daemon also recognizes /Applications/Sentinel Monitor.app. Use one copy. Development previews have a separate notification identity and are excluded from daemon delivery.

```sh
mkdir -p ~/Applications
ditto -x -k "Sentinel-Monitor-0.14.0-macos-$(uname -m).zip" ~/Applications
codesign --verify --deep --strict "$HOME/Applications/Sentinel Monitor.app"
"$HOME/Applications/Sentinel Monitor.app/Contents/MacOS/SentinelMonitor" --verify-install
open "$HOME/Applications/Sentinel Monitor.app"
```

The ZIP contains an ad-hoc signed, unnotarized build. Gatekeeper may block downloads. Do not disable macOS protections. The signature check verifies integrity only. The viewer uses the pipx interpreter with the bundled v1 snapshot reader. A matching 0.14.0 daemon is required for full coverage and alert routing. An older 0.13.1 CLI can supply dependencies for read-only preview. Launch the installed copy before requesting notifications in 감시 상태. The preview and release use different bundle IDs. Avoid launching additional copies from temporary directories. Without permission or the app, critical local alerts use a generic message without detail navigation.

## Check collection

Run `sentinel doctor --json` after login. Check the current collector states and the network scope. The template enables file and network monitoring and watches local Claude Code logs. Missing paths can limit coverage. Enabling the optional viewer does not enable additional collectors.

To include Codex Desktop, interactive CLI sessions and spawned agents, add the following entry to the existing `security.agent_logs.parsers` list in `~/.config/sentinel/config.yaml`. Keep the other entries.

```yaml
- type: codex_desktop
  log_dir: "~/.codex/sessions"
```

Run `sentinel restart`, make a new tool request in Codex, then check `sentinel sessions --since 1h` or the AI activity view. The reader skips existing history on startup. It observes local records and cannot block commands. Dedicated Codex exec logs use the separate `codex_cli` parser.

## Removal and recovery

Quit the viewer and move only the installed app to Trash to keep the daemon. To stop a fresh installation use ~/.local/bin/sentinel uninstall before pipx uninstall sentinel-mac. Do not use --purge if you want to keep history. For an existing pipx service, stop the service before replacing the package. Keep the prior wheel available and restore it with pipx install --force followed by its wheel path, then run sentinel start and sentinel doctor --json. Confirm a fresh PID and event. A development LaunchAgent pointing outside pipx needs its own backed-up plist restored. Do not assume a pipx reinstall changes that path.
