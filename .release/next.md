<!--
The hand-written part of the next release: what is new, why it matters, and
what an upgrade needs. It is placed above the list of commits in the GitHub
release and in CHANGELOG.md.

Write below this comment. Use "###" for headings -- "##" is the level of the
version itself. A release with nothing written here is refused. A beta from
dev keeps the text; the stable release from main empties this file again.

Nothing inside an HTML comment is published.
-->

### Forged reports no longer hold up the monitoring

Anyone can send a DMARC report. One with many addresses kept the integration
busy looking up host names, for hours in the worst case, and until then nothing
was reported. Problems are now recorded at once, and the lookup delays a
message by five seconds at most.

### Important messages come first

A flood of forged senders could push out the message about your own server.
Errors now go out before warnings, and six or more new foreign senders share
one message with the total and the ten most active addresses. The attribute
`problems` of the problem sensor lists the 20 most severe problems at most, with
up to three reporters each; the new attribute `problem_count` has the full
number.

### Text from reports stays text

Reporter names, host names and the like come from whoever sends the report.
They could put a link or formatting into a message. They are now shown as plain
text, with `hxxps://` in place of `https://`, and long values are cut.

The same goes for the attributes of the sensors. `by_reporter` of the DMARC
messages sensor lists the 20 reporters with the most messages; the new attribute
`reporter_count` has the full number.

### An end date in the future no longer keeps an alarm open

A report chooses its own period. With an end far in the future its problem was
never resolved, and a clean report could declare other problems resolved too
early. The period now ends when Stalwart received the report at the latest. A
problem that is already stuck resolves by itself after the update.
