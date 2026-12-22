- C-no-shared-google-client [cli] scro ships no Google OAuth client: each person makes their own for `scro key add google-workspace` — a shared client with Gmail and Drive scopes needs Google's verification, and would make scro a party to every person's sign-in.

The CLI takes a Desktop app's client file with `--client`. A Personal app needs
no verification and its sign-in has no 7-day end. The file signs nobody in by
itself, and the person keeps it for `scro key replace`.

The CLI never offers `https://mail.google.com/`: `gmail.modify` covers daily
work and cannot delete mail for good.
