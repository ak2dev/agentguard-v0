# Running AgentGuard on Windows

Install Node.js 22.18+ (22.x) or 24.11+, keep the extracted project in a normal, writable folder, and run `npm ci --ignore-scripts` in it once to install the locked scanner parsers. Open **Start AgentGuard.cmd** from File Explorer. The launcher starts a hidden background supervisor, waits for the local health check, and opens [AgentGuard](http://127.0.0.1:43188/). You can close the launcher window and browser without stopping the background process.

The supervisor checks the server every two seconds and restarts its own server after a crash or repeated failed health checks. Restart delays increase after repeated failures. It prevents duplicate supervisors for the same user, project, and port. If another AgentGuard instance already occupies the port, it monitors that instance without taking ownership; it never terminates an unrelated process.

## Automatic startup and controls

| File | Action |
| --- | --- |
| **Enable automatic startup.cmd** | Creates an AgentGuard shortcut in the current user's Windows Startup folder, then starts the application. |
| **Start AgentGuard.cmd** | Starts the background supervisor and opens the website. |
| **Stop AgentGuard.cmd** | Requests supervisor shutdown and stops only the server it owns. Automatic startup remains enabled. |
| **Restart AgentGuard.cmd** | Stops and starts the supervised server. Use this after changing local configuration. |
| **Disable automatic startup.cmd** | Removes AgentGuard's Startup shortcut. Use Stop separately to stop a running instance. |

Automatic startup runs at Windows sign-in. It is a user-level Startup shortcut, not a Windows service or an externally hosted website. The computer must be awake and the user session active. Signing out, shutting down, or disabling Windows Startup applications can stop or prevent the application. Moving the project requires disabling startup before moving it and enabling startup again from the new location.

A process launched through a temporary coding-tool session can still be stopped when that session ends. To activate background operation in your own Windows session, open **Start AgentGuard.cmd** once from File Explorer, or sign in again after automatic startup has been enabled. Installing the shortcut alone does not demonstrate that a future Windows sign-in has been tested.

## Troubleshooting

Open [http://127.0.0.1:43188/health](http://127.0.0.1:43188/health). A running server returns JSON containing `"service":"AgentGuard"` and `"status":"ok"`. If the site is unavailable, run **Start AgentGuard.cmd** and read its message. Another application using port 43188 is left untouched.

The project-local `.agentguard-runtime` folder contains `state.json` and the bounded `supervisor.log`. State reports whether AgentGuard is starting, running, restarting, monitoring an existing instance, blocked by an occupied port, or stopped. Raw server output, API keys, and scanned source are not copied into this log. These runtime files are not part of the release archive.

For a status check from the project folder, run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\src\windows-launcher.ps1 -Action Status
```

The launcher does not change the machine's execution policy. If organizational policy blocks local scripts or Startup applications, follow the policy managed on your computer.
