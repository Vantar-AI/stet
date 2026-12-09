# Rex demo: Stet waits for a signature

A 30-second demo of `stet check --watch --term-state`. Stet reports its state to the terminal tab with OSC 7501. Rex shows it as a badge: blocked while a high-risk fact waits for a person, then done.

1. Install Rex: https://www.superlogical.com/rex/download
2. Open a tab in the Stet repo and run `bun install` once.
3. Start a recording of the window with Cmd+Shift+5.
4. Run:

   ```bash
   bash examples/rex-demo/demo.sh
   ```

The script uses the local build (`bun src/cli.ts`), not npm. It creates a temporary fact folder, attests two facts (one high risk, so it stays `pending_sign`), starts `stet check --watch` in the background, signs the high-risk fact after 8 seconds and ends when the watch reports that every fact is valid. The temporary folder is deleted at the end.

`DEMO_WAIT=<s>` changes the time before the signature (default 8). `DEMO_HOLD=<s>` keeps the final state visible (default 3).

The script works in any terminal. Outside Rex the states are not shown, the rest of the output is the same.
