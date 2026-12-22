/**
 * Default serialized size ceiling for a translated upstream request body (4 MiB, matching
 * `@gray/config`'s `BODY_PARSE_MAX_BYTES` default): shared single source of truth for both
 * Gray Gateway (`@gray/translation`) and `gray-client`.
 */
export const TRANSLATED_BODY_MAX_BYTES = 4n * 1024n * 1024n;
