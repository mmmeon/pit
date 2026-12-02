# awkward scenarios

and how they are handled.

## terminal raw mode

a terminal in raw mode (full screen, or reading keys) is skipped.

## pipes

when another foreground program is reading the terminal (as stdin, or by
opening it, like ssh asking for a password) it's skipped.

when gpg-agent doesn't say who asked, anything reading the terminal counts, the command itself included.
it's looked for again while the prompt is open: one that turns up then cancels it, and gpg is told why.

## proxy

when behind a proxy the origin is the proxy's client.
if the client is unclear, the title names only a tmux pane, marked with a `?`.

## popup can't open

if the client already has a popup, the prompt is asked in place on gpg's terminal,
or in a pane only with inline `auto` and nothing full-screen showing.

## nothing found

if there's nowhere to ask and pending is off, gpg gets a "No pinentry" error saying why.

## pending

with `pending = "wait"`, a prompt with nowhere to go waits for `pit answer`.
it has the same timeout as any other: the one gpg-agent sets.
