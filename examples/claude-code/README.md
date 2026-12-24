# Stet for Claude Code, installed by a company

The IT department installs three files with its device manager (Intune, Jamf, Kandji, Group Policy) as root or administrator. Claude Code then asks Stet before each tool call. A setting of the user or of a project does not turn this off.

| File here | Goes to |
|---|---|
| `managed-settings.json` | macOS `/Library/Application Support/ClaudeCode/`, Linux `/etc/claude-code/` (see [the documentation](https://code.claude.com/docs/en/managed-settings)) |
| `stet-claude-code-hook.mjs` | `/etc/stet/` |
| `mandate.json` | `/etc/stet/` : your rules. The action is the name of the tool |

Then correct the two paths to `node` and to `dist/cli.js` in `managed-settings.json` (`npm root -g` shows the folder), and run `stet init` once in `~/.stet-work` for each user. The files must belong to root, and users must not be able to write to them.

## What must not be left out

We tried to run a forbidden command in a container, with Claude Code 2.1.358 on Linux and a stand-in for the model. With the files as they are here it never ran. Each line below names what breaks when you leave it out.

| Part | Without it |
|---|---|
| `\|\| exit 2` after the hook | The hook file is missing or broken: **the command runs**. Claude Code stops a tool only for exit code 2 |
| `"NODE_OPTIONS": ""` in `"env"` | A user sets `NODE_OPTIONS` to a file that ends the hook early: **the command runs**. The other four variables there are a precaution: `BASH_ENV` had no effect in our test, and we did not try the two for libraries |
| The clean environment that the hook gives to `stet` | A user sets a false date for Stet, and a mandate that has ended counts again: **the command runs** |
| Full paths for `node` and `stet` | A user puts another program called `stet` first in the `PATH`: **the command runs** |
| A `timeout` longer than the 20 seconds that the hook gives Stet | The hook is cut off: **the command runs** |

What did not help the user: `disableAllHooks` in the user settings or in `--settings`, `--dangerously-skip-permissions`, `--bare`, a hook of their own that answers "allow", their own `STET_MANDATE`, a changed date for Stet (`STET_TODAY`), another `HOME`, no `stet` on the computer, and a second call next to an allowed one.

## Limits

- It holds the agent, not a person with full rights on the computer. Whoever may become root can remove it. Whoever starts another program than Claude Code is not checked.
- The agent runs as the user. It can change the receipts in `~/.stet-work`, but not the rules. For receipts that the agent cannot touch, use `stet gateway` on another computer.
- A `Bash` rule compares the whole command. Allow a short list. A pattern for "safe" commands is easy to get around.
- `ask` becomes a question in the window of Claude Code. The yes is a click, not a signature. Without a window (`claude -p`) nothing runs.
- Amounts are not read. For tools that move money, use `stet gateway` with `tool_map`.
- A tool that fails has no receipt for the end of the call.
- Not tested: macOS with a real device manager, Windows.
