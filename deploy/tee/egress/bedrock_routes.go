package main

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Amazon Bedrock's runtime API as an endpoint route (docs/design/lane-provider-routes.md §4.1): the
// one /route/ remainder with an encoded separator egress forwards. A profile ARN holds one '/', and the entry sends the
// model as one path segment encoded once, so the ARN's '/' arrives as %2F; every other %2F or %5C stays
// egress_path_refused (hasEncodedSeparator). This is the twin of @gray/snapshot bedrock-host.ts
// (`bedrockEncodedArnPath`); both read the shared cases in test/egress-path-parity.json.

// bedrockRegions is @gray/lane's BEDROCK_REGIONS (workers/packages/lane/src/bedrock-regions.ts, re-exported by
// @gray/snapshot bedrock-host.ts): the commercial regions a Bedrock runtime host may name. gray-lane-verify reads the
// same list. TestBedrockRegionsMatchSnapshot holds the two lists equal.
var bedrockRegions = []string{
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
}

// bedrockModelMaxBytes is the console's bound on an upstream_model.
const bedrockModelMaxBytes = 256

var (
	bedrockRuntimeHost = regexp.MustCompile(`^bedrock-runtime\.([a-z0-9-]+)\.amazonaws\.com$`)
	bedrockProfileARN  = regexp.MustCompile(`^arn:aws:bedrock:([a-z0-9-]+):([0-9]{12}):application-inference-profile/([A-Za-z0-9][A-Za-z0-9._-]*)$`)
	bedrockConverse    = regexp.MustCompile(`^/model/([^/]+)/(?:converse|converse-stream)$`)
)

// bedrockRuntimeRegion is the region of a Bedrock runtime host (bedrock-runtime.<region>.amazonaws.com, the region in
// bedrockRegions), or "" when host is none.
func bedrockRuntimeRegion(host string) string {
	match := bedrockRuntimeHost.FindStringSubmatch(host)
	if match == nil || !slices.Contains(bedrockRegions, match[1]) {
		return ""
	}
	return match[1]
}

// bedrockARNSegment is the profile ARN a converse remainder names, decoded once, when its segment is exactly that ARN
// encoded once (':' as %3A, the one '/' as %2F, nothing else escaped), with the ARN's region; "" otherwise. It needs no
// row, so plan can refuse every other encoded separator before the lookup, as it did before the exception.
func bedrockARNSegment(remainder string) (arn, region string) {
	match := bedrockConverse.FindStringSubmatch(remainder)
	if match == nil {
		return "", ""
	}
	segment := match[1]
	model, err := url.PathUnescape(segment)
	if err != nil || len(model) > bedrockModelMaxBytes {
		return "", ""
	}
	parts := bedrockProfileARN.FindStringSubmatch(model)
	if parts == nil || bedrockModelSegment(model) != segment {
		return "", ""
	}
	return model, parts[1]
}

// bedrockModelSegment is encodeURIComponent of a model the ARN or model-ID rule took: ':' and '/' are its only bytes
// outside the unreserved set.
func bedrockModelSegment(model string) string {
	return strings.NewReplacer(":", "%3A", "/", "%2F").Replace(model)
}

// bedrockEncodedARNPath reports whether remainder is the one encoded-separator path a row may carry: the row's host a
// Bedrock runtime host, its prefix "/", and remainder /model/<profile ARN of the host's region, encoded once>/converse
// or /converse-stream.
func bedrockEncodedARNPath(host, pathPrefix, remainder string) bool {
	if pathPrefix != "/" {
		return false
	}
	region := bedrockRuntimeRegion(host)
	if region == "" {
		return false
	}
	arn, arnRegion := bedrockARNSegment(remainder)
	return arn != "" && arnRegion == region
}
