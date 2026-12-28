<!--
The hand-written part of the next release: what is new, why it matters, and
what an upgrade needs. It is placed above the list of commits in the GitHub
release and in CHANGELOG.md.

Write below this comment. Use "###" for headings -- "##" is the level of the
version itself. A release with nothing written here is refused. A beta from
dev keeps the text; the stable release from main empties this file again.

Nothing inside an HTML comment is published.
-->

### The alarm for your own mail server always gets through

A forged report with many made-up TLS errors or policy values could push out
the message that DMARC fails for your own server. That message now goes out
before everything else and is the last to be dropped.

Six or more new problems of the same rule share one message with the total and
the ten most frequent. So far only foreign senders did. Up to five are still
reported one by one.

### The list of problems always fits into the history

Home Assistant does not record attributes beyond 16 KB. Long names in Chinese
characters or emojis could push `problems` of the problem sensor over that
limit. Titles and reporters in it are now cut by their size in bytes.
