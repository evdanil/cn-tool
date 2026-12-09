# Install with a Python in /opt and a virtual environment in your home

[Documentation](README.md) · [Installation and first run](installation.md) · [Project README](../README.md)

This guide is for a Linux or macOS server or workstation where the Python you want to use is not the
system Python: it lives in its own directory, here `/opt/python3.13`, and cn-tool is installed for one
user in a virtual environment in that user's home directory. Nothing is installed into `/opt`, and no
root access is needed after the Python exists. Windows has its own page: see [Windows](windows.md).

The command names are `cn`, `cn-tool` (the same program) and, with the `webui` extra, `cn-web`. The
examples use cn-tool 0.14.1 and `/opt/python3.13`; use the version you want and the path of your own
Python. Run every command as the user who will run cn-tool, not as root.

## 1. The Python in /opt

cn-tool needs Python 3.10 or newer. Use one of the two ways below.

**An existing build.** Ask the administrator who provides it for the path of its `python3.x` program,
for example `/opt/python3.13/bin/python3.13`. Do not use a path you only guess.

**A build from source.** Download the source of a supported release from python.org, unpack it, and
install the build dependencies listed in CPython's README and in the CPython developer guide for your
distribution. Without them the build finishes but leaves modules out (see
[Troubleshooting](#7-troubleshooting)). Then, as a user who may write to `/opt` (usually root, for this
one step only):

```bash
./configure --prefix=/opt/python3.13 --enable-optimizations --with-ensurepip=install
```

```bash
make
```

```bash
make altinstall
```

`--enable-optimizations` runs CPython's test-based profiling and makes the build take much longer.
`altinstall` installs `python3.13` and leaves out the plain `python3` name, so it never replaces another
Python. Keep the build directory until the check below has passed.

Check the interpreter, whichever way you got it. The command exits with an error and names the module
when the version is older than 3.10 or a module is missing (pandas and the web interface need `ssl`,
`sqlite3` and `ctypes`, and the next step needs `venv`):

```bash
/opt/python3.13/bin/python3.13 -c "import sys; assert sys.version_info >= (3, 10), sys.version; import ssl, sqlite3, ctypes, venv; print('ok', sys.version.split()[0])"
```

## 2. The virtual environment in your home directory

Create it with that interpreter, and upgrade pip inside it:

```bash
/opt/python3.13/bin/python3.13 -m venv ~/.venvs/cn-tool
```

```bash
~/.venvs/cn-tool/bin/python -m pip install --upgrade pip
```

Install cn-tool, with the version pinned. The first command installs the command line only; the second
adds the web interface (see [WebUI](webui.md)), which pulls in NiceGUI and keyring:

```bash
~/.venvs/cn-tool/bin/python -m pip install "cn-tool==0.14.1"
```

```bash
~/.venvs/cn-tool/bin/python -m pip install "cn-tool[webui]==0.14.1"
```

Calling `~/.venvs/cn-tool/bin/python -m pip` (instead of a bare `pip`) is the way to be sure that the
package goes into this environment. Check that the installed packages agree with each other:

```bash
~/.venvs/cn-tool/bin/python -m pip check
```

**Without access to PyPI.** On a machine that has internet access, with the same Python minor version
(3.13 here) and the same operating system and processor type as the server, download the wheels:

```bash
python3.13 -m pip download "cn-tool[webui]==0.14.1" --dest wheelhouse
```

Copy the `wheelhouse` directory to the server, then install from it only, so that pip never asks a
package index:

```bash
~/.venvs/cn-tool/bin/python -m pip install --no-index --find-links ~/wheelhouse "cn-tool[webui]==0.14.1"
```

## 3. Put the commands on PATH

The programs in the environment's `bin` directory start with that environment's Python by themselves,
so you do not have to activate it. Link them into `~/.local/bin`:

```bash
mkdir -p ~/.local/bin
```

```bash
ln -sf ~/.venvs/cn-tool/bin/cn ~/.venvs/cn-tool/bin/cn-tool ~/.venvs/cn-tool/bin/cn-web ~/.local/bin/
```

(`cn-web` exists only with the `webui` extra; leave it out of the command otherwise.) If `cn` is not
found after a new login because `~/.local/bin` is not on PATH, add it to `~/.profile` (`~/.zprofile` on macOS):

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile
```

An alias in `~/.bashrc` is the other way: `alias cn='~/.venvs/cn-tool/bin/cn'`. An alias works only
in an interactive shell, not in a cron job or a script, so prefer the links. Activating the environment
(`source ~/.venvs/cn-tool/bin/activate`) also works and is optional.

If another program called `cn` comes first on your PATH, use `cn-tool`. Then check:

```bash
cn --version
```

The first line is `cn-tool v0.14.1 hash ...`, the second names the copyright holder.

## 4. First run

**Configuration.** cn-tool reads `~/.cn`, and `cn init` writes a commented starting file there (it never
overwrites an existing file; it exits 2 and changes nothing):

```bash
cn init
```

Edit `~/.cn` in a text editor and set `endpoint` in `[api]` as [Installation and first run](installation.md#first-run)
describes, then check the setup:

```bash
cn doctor
```

While `[api] endpoint` is not set, `cn doctor` still runs: it reports `Infoblox API`, `Config Repo` and
`Active Dir` as `off`, `Cache` as `ok` and the theme, and exits 0. Once the endpoint is set, it also
checks the credentials and the Infoblox WAPI; see [Credentials](credentials.md) for the account.

**Where files go.** All of these are in the home directory of the user who runs cn-tool, and the
settings in [Configuration](configuration.md) move them:

| File | Holds | Setting that moves it |
| --- | --- | --- |
| `~/.cn` | the configuration | `-c FILE` adds another file |
| `~/cn.log` | the log | `[logging] logfile` |
| `~/report.xlsx` | the accumulating report | `[report] filename` |
| `~/.cn-cache` | the configuration search cache | `[cache] directory` |
| `~/.cn-ping-history.db` | the Ping Monitor's history | `[ping] history_file` |
| `~/.cn-ping-history.db-extra` | descriptions and recorded Infoblox names the browser interface keeps beside that history | follows `[ping] history_file` |
| `~/.cn-web-session`, `~/.cn-web.lock` | the running web interface | none; removed when it ends |

Configuration history snapshots are in the directory that `[config_repo]` names; see
[Configuration history and browser](config-analyzer.md). None of these is inside the virtual
environment.

**Credentials.** The command line reads the login from `TACACS_PW` and the Infoblox account's
`INFOBLOX_PW`, or from a GPG file, and it never asks the keyring. Without a terminal it never prompts
(exit 3), so a cron job needs one of those sources; see [Credentials](credentials.md). Only the web
interface can remember a password in the operating system's store (Linux: Secret Service through
keyring, in a local desktop session). On a headless server there is none: cn-tool treats the store as
unavailable and the web interface asks for the password each time. Nothing needs to be installed or
configured for that. On macOS the Keychain is used.

**The web interface.** It listens only on `127.0.0.1`, so it cannot be reached from another machine
directly. The port is chosen by the system unless you give one; on a server choose one, so that a
tunnel can point at it:

```bash
cn-web --no-browser --port 8765
```

In a terminal it prints the launch link, `http://127.0.0.1:8765/bootstrap#...`. The part after `#` is a
one-use token: open this link, not the bare address (the address alone answers 403). Without a
terminal (cron, `nohup`, a service) it prints nothing, so run it in a terminal session, for example
inside `tmux`. Stop it with **Quit application** in the browser or Ctrl+C in that terminal; use
`kill -INT PID` from another session. A plain `kill` (SIGTERM) ends the process but leaves
`~/.cn-web-session` behind and a start afterwards finds that it is stale and starts a new session.

There is one session per user: starting `cn-web` again while it runs reopens the browser on it with a
new link instead of starting a second one. On a host with several users, each user needs a different
`--port`.

To use it from your own computer, forward the port over SSH and keep the command running:

```bash
ssh -L 8765:127.0.0.1:8765 user@server
```

Then open the launch link that `cn-web` printed on the server in the browser of your own computer; it
names `127.0.0.1:8765`, which the tunnel forwards. Use the same port number on both sides.
`cn-web` has no option to listen on another address.

## 5. Upgrade, pin and uninstall

Upgrade by installing the version you choose, which is also the new pinned version:

```bash
~/.venvs/cn-tool/bin/python -m pip install --upgrade "cn-tool[webui]==0.14.1"
```

To see which versions exist:

```bash
~/.venvs/cn-tool/bin/python -m pip index versions cn-tool
```

Stop `cn-web` before you upgrade. Read the [release highlights](release-notes.md) for the changes
between your version and the new one. To go back, install the earlier version the same way.

To uninstall, delete the environment and the links. A link whose target is gone only dangles:

```bash
rm -rf ~/.venvs/cn-tool
```

```bash
rm -f ~/.local/bin/cn ~/.local/bin/cn-tool ~/.local/bin/cn-web
```

The user's data stays: `~/.cn`, `~/cn.log`, `~/report.xlsx`, `~/.cn-cache`, `~/.cn-ping-history.db`
(with its `-extra` file) and anything the web interface left in the operating system's store. Remove
the ones you do not want by hand. Reinstalling later finds them again.

## 6. Several users on one host

Each user makes a venv in their own home directory with the same `/opt` interpreter, by repeating steps
2 to 4 as that user. The users share the read-only Python in `/opt` and nothing else: each has their own
packages, version and configuration, and can upgrade alone. Each user also needs their own `--port` for
`cn-web`.

Never do these:

- Do not run `pip install cn-tool` as root, or with `sudo`, against the Python in `/opt` (or against any
  system Python). It mixes cn-tool's dependencies with the packages every other user and program of
  that Python sees, and upgrading one then breaks another.
- Do not use `sudo pip`, or `--break-system-packages`, for cn-tool.
- Do not create the environment with `--system-site-packages`, and do not point `PYTHONPATH` at another
  Python's packages: the environment must see only its own.
- Do not share one environment between users, or put it in `/opt`. The users would need write access to it
  and would upgrade each other without asking.
- Do not copy or move an environment to another path or machine: its scripts name the Python and the
  directory by absolute path. Create it again there.

## 7. Troubleshooting

**`ModuleNotFoundError: No module named '_ssl'` or `'_sqlite3'`, or pip says the `ssl` module is not
available.** The Python in `/opt` was built without the development packages for OpenSSL or SQLite:
CPython leaves such a module out and still finishes the build. Install the build dependencies listed in
CPython's README, build again with the commands in step 1 and delete the environment and create it
again with the new interpreter. Run the one-line check in step 1 before you build the environment.

**The environment's Python is the wrong one, or no longer starts, after the Python in `/opt` was
upgraded or moved.** The environment records the interpreter it was made with: `home =` in
`~/.venvs/cn-tool/pyvenv.cfg` is the directory of that Python. Check what it uses:

```bash
~/.venvs/cn-tool/bin/python -c "import sys; print(sys.version.split()[0], sys.base_prefix)"
```

If it shows a different or missing Python, delete the environment and repeat steps 2 and 3 with the
current interpreter. Do this after a change of the minor version too (3.13 to 3.14), because installed
packages are not carried over. The configuration and the other files in the home directory are not
touched.

**keyring errors in the web interface, or no Remember credentials option.** There is no working
Secret Service on the machine, which is normal on a headless server; see step 4. Sign in each time, or use
`INFOBLOX_PW` or a GPG file. The command line is not affected.

**`cn-tool Web could not listen on port 8765: it is in use.** `cn-web` exits with status 3. Another
program holds the port, or a previous session ended a moment ago. Wait a minute and try again, or pick
another port. If it is your own `cn-web` that runs, start `cn-web` without `--port` to reopen it.

**`cn-web` says to install the web interface.** The environment lacks the `webui` extra. Run the second
install command of step 2.

**`cn: command not found`.** The link in `~/.local/bin` is missing or dangling (the environment was
deleted), or `~/.local/bin` is not on PATH. Check with `ls -l ~/.local/bin/cn` and `echo $PATH`.
