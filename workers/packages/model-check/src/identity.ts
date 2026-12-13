/**
 * The built-in model-check identity (decided by the user 2026-11-06, docs/model-authenticity-workflow.md "Probes are not
 * billed"): every probe goes through Gray's gateway as a request of one internal workspace that no person can sign in to
 * and that holds no credit. It is the same in every environment and is set up by nobody: the console writes its rows
 * when it first needs them (`ensureModelCheckIdentity` in workers/console) and derives its API key from MASTER_KEY
 * (@gray/verifier `modelCheckApiKey`), as the deploy tools derive the ticket keys. No setting names the workspace or
 * holds the key any more: MODELTRACE_WORKSPACE_ID and MODELTRACE_API_KEY are gone.
 *
 * The rows are those the console's own workspace creation writes (control/workspaces.ts `createWorkspace`), for a user
 * of its own: control_users, control_workspaces (the default home region), control_workspace_states ('active'),
 * control_members ('owner'), control_financial_owners, and the key's control_keys row (every model, no spend limit, no
 * expiry, the console's highest requests-per-minute). A probe is free only with a ticket the console signs; the key alone
 * is a customer without credit, answered 402, as before.
 */

/** The workspace every probe is a request of: a lower-case UUID, as the console's `id()` makes them. */
export const MODEL_CHECK_WORKSPACE_ID = "6d6f6465-6c63-4865-8b6b-000000000001";

/** The workspace's only member and its key's owner. */
export const MODEL_CHECK_USER_ID = "6d6f6465-6c63-4865-8b6b-000000000002";

/**
 * The wallet of that user's row: not an address, so no sign-in (a wallet's signature, a passkey, zkLogin) ever resolves
 * to the user, and the welcome credit, which a sign-in grants, never reaches the workspace.
 */
export const MODEL_CHECK_USER_WALLET = "gray:model-check";

/** The workspace's name, as operators' views show it. */
export const MODEL_CHECK_WORKSPACE_NAME = "Gray model check";

/**
 * The version of the API key the console derives from MASTER_KEY. A new version is a code release, as a new ticket kid
 * is: the console then writes the new key's row and, once that key is in place, revokes the identity's other keys (a
 * console rolled back to an older version meets its revoked key and revokes nothing).
 */
export const MODEL_CHECK_API_KEY_KID = "v1";

/** The id of the control_keys row of the key of version `kid`. */
export const modelCheckKeyId = (kid: string): string => `key_model_check_${kid}`;
