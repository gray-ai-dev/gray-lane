/**
 * What a check's kind, its code or a claim looks like in a stored report. For minutes after a deploy an instance of the
 * build before it still reads the reports the new one writes, so a reader keeps a name it does not know and leaves that
 * one thing unjudged (@gray/verifier `decodeSignedReport`, @gray/snapshot `parseSignedProbeReport`). Text that is no name
 * still makes the report unreadable.
 */
export const STORED_NAME = /^[a-z][a-z0-9_]{0,63}$/;
