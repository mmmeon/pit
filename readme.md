# pit: gpg-agent pinentry for terminals and tmux

## setup

1. in `$GNUPG_HOME/gpg-agent.conf`:

   ```
   pinentry-program /path/to/pit
   ```

   then `gpg-connect-agent reloadagent /bye`

2. optionally create `~/.config/pit/config.toml` (from `config.toml`)

## terminals

- a command run outside tmux is asked in place on its terminal
- same when no tmux client is attached, or the popup can't open
- waiting for `pit answer` in any terminal (see `pending` in `config.toml`)

## tmux

- popup on your most recently active client, sized to fit. Never on a
  read-only client, nor in a shared session on someone else's, who
  could see the prompt and answer it. Needs tmux 3.3 or later
- your other clients get a status-line note: "pinentry: gpg - prompt
  open on /dev/pts/15"
- the title names the command and pane that asked, e.g.
  "git commit @ work:2.1"
- in place in a pane instead, when the command that asked has it to
  itself (see `[tmux]` inline in `config.toml`)
- closes when gpg-agent kills the pinentry; no leftover files

## elsewhere

- a graphical pinentry, when there's a display (see `[gui]` in `config.toml`)

## preview

`pit preview` lists sample prompts (a key, a wrong passphrase, a new
passphrase, a card, ssh, a confirmation), and `pit preview NAME` shows one
with your settings, one at a time: a popup in tmux, in place elsewhere.
The samples are made from gnupg's own messages, in your language when its
translation is installed, as gpg-agent would send them. Nothing typed is
kept, and no key or card is looked up.

## screenshots

bar (default), along the bottom of the client:

```
┌─ gpg · git commit @ work:2.0 ────────────────────────────────────────┐
│ Please enter the passphrase to unlock the OpenPGP secret key         │
│ "User <user@example.org>" · 255-bit EDDSA key, ID 3AA5C34371567BD2   │
│ created 2024-03-01.                                                  │
│ Passphrase: [•·•·]                                                   │
└──────────────────────────────────────────────────────────────────────┘
[work] 0:zsh- 2:git*
```

box, centered:

```
┌─ gpg · git commit @ work:2.0 ─────────────────────────────────┐
│ Please enter the passphrase to unlock the OpenPGP secret key: │
│ "User <user@example.org>"                                     │
│ 255-bit EDDSA key, ID 3AA5C34371567BD2,                       │
│ created 2024-03-01.                                           │
│                                                               │
│ Passphrase: [•••·]                                            │
└───────────────────────────────────────────────────────────────┘
```

line, the description summed up in the title, after gpg-agent's note
when a request is from a remote site:

```
┌─ gpg · User <user@example.org> · git commi… ─┐
│ Passphrase: [••·•]                           │
└──────────────────────────────────────────────┘
```

in place, on a terminal outside tmux:

```
~/src $ git commit -S -m 'Fix typo'
 Please enter the passphrase to unlock the OpenPGP secret key
 "User <user@example.org>" · 255-bit EDDSA key, ID 3AA5C34371567BD2
 created 2024-03-01.
 Passphrase: [••··]
```

pit answer, in any terminal, for a prompt left waiting:

```
~ $ pit answer
 gpg · git commit @ work:2.0
 Please enter the passphrase to unlock the OpenPGP secret key
 "User <user@example.org>" · 255-bit EDDSA key, ID 3AA5C34371567BD2
 created 2024-03-01.
 Passphrase: [••··]
```
