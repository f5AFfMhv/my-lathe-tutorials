# My personal AI generated documentation using lathe


## lathe

Generate hands-on, multi-part technical tutorials on demand. Lathe runs a local
web UI where you work through tutorials yourself, with LLM-tuned skills that make
the content approachable. It integrates with coding agents (Claude Code, Cursor,
and others) so you can generate tutorials with a prompt like
`/lathe build a 3D Slicer in Erlang`.

Repository: <https://github.com/devenjarvis/lathe>

## Requirements

- A supported platform: Linux, macOS, or Windows (amd64 / arm64)
- **Go 1.25+** — only needed for the `go install` or build-from-source methods
  (check with `go version`)

## Installation

Choose the method that fits you best.

### 1. Homebrew (macOS)

```sh
brew install devenjarvis/tap/lathe
```

### 2. Install script (Linux / macOS)

```sh
curl -sSf https://raw.githubusercontent.com/devenjarvis/lathe/main/install.sh | sh
```

### 3. Install with `go install`

Requires Go 1.25+. This fetches, builds, and places `lathe` in `$(go env GOPATH)/bin`:

```sh
go install github.com/devenjarvis/lathe@latest
```

Make sure that directory is on your `PATH`:

```sh
export PATH="$PATH:$(go env GOPATH)/bin"   # add to ~/.zshrc or ~/.bashrc to persist
```

### 4. Build from source

```sh
git clone https://github.com/devenjarvis/lathe
cd lathe
go build -o lathe
sudo mv lathe /usr/local/bin/
```

## Post-install: enable the `/lathe` skill

After installing the binary, register the skills so the `/lathe` command becomes
available inside your coding agent (Claude Code, Cursor, etc.):

```sh
lathe skills install
```

This writes skill files into your agent's skills directory (for Claude Code:
`.claude/skills/lathe*`).

## Verify the installation

```sh
lathe --version
lathe --help
```

If you see "command not found", the install directory is not on your `PATH` —
re-check the `export PATH=...` step above.

## Updating

- **Homebrew:** `brew upgrade devenjarvis/tap/lathe`
- **`go install`:** re-run `go install github.com/devenjarvis/lathe@latest`
- **From source:** `git pull` and rebuild

## Uninstall

```sh
# Remove whichever location you installed to:
rm "$(go env GOPATH)/bin/lathe"     # go install
sudo rm /usr/local/bin/lathe        # built from source
brew uninstall lathe                # Homebrew
```
