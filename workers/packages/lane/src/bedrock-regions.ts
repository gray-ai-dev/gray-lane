/**
 * The commercial (`aws` partition) regions an Amazon Bedrock runtime host may name
 * (`bedrock-runtime.<region>.amazonaws.com`). A list of data, kept by hand: a region missing here only keeps a provider
 * from registering until it is added, and every name on it is under amazonaws.com.
 *
 * One list for every reader. It lives here, in a file that imports nothing, because gray-lane-verify (which depends on
 * @gray/lane, not on @gray/snapshot) checks a Bedrock attempt's host against it, and @gray/snapshot reads it for its
 * Bedrock base URL rules (bedrock-host.ts re-exports it, and the console pages reach it through that file by a relative
 * path). Egress holds the Go copy (deploy/tee/egress/bedrock_routes.go `bedrockRegions`), and its test reads this
 * file.
 */
export const BEDROCK_REGIONS: readonly string[] = Object.freeze([
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "ca-central-1",
  "sa-east-1",
  "eu-central-1",
  "eu-central-2",
  "eu-north-1",
  "eu-south-1",
  "eu-south-2",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-south-2",
  "ap-southeast-1",
  "ap-southeast-2",
]);

/** Whether `host` is exactly a Bedrock runtime host of a listed region: `bedrock-runtime.<region>.amazonaws.com`. */
export function isBedrockRuntimeHost(host: string): boolean {
  return BEDROCK_REGIONS.some((region) => host === `bedrock-runtime.${region}.amazonaws.com`);
}
