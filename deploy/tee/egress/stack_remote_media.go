package main

import (
	"encoding/json/jsontext"
	"regexp"
	"strconv"
	"strings"
)

// Media the vendor fetches (P1 destination, ruled 2026-12-22). An image, a document or a clip given by address makes the
// vendor request that address, and the address can carry content of the customer's. So a forwarded body names no such
// address the customer's own body does not: the relay may remove one, move it, or put the media inline, never add one or
// change it. The refusal is at the address's path, as at any kept limit, with one exception (errStackRestoredMedia).

// stackMediaMembers are the members the vendors read media from: the address itself, an object with it in `url`, or a
// list of either. Anthropic's `source` objects are read by their own `type`, `url` (walkRemoteMedia).
var stackMediaMembers = setOf("audio", "audio_url", "document_url", "file_uri", "file_url", "fileUri", "image", "image_url",
	"video", "video_url")

// stackMediaSchema is where a body holds a JSON schema: a tool's parameters and a structured answer's format. What it
// names is data to the vendor, never media. It is a place and not a member name: a stored prompt's variables have names
// the relay chooses, and media in one is fetched.
var stackMediaSchema = regexp.MustCompile(`^(?:(?:/input/\d+)?(?:/(?:tools|functions|functionDeclarations)/\d+)+(?:/function)?/(?:input_schema|parameters)` +
	`|/(?:response_format/json_schema|text/format|output_config/format|output_format)/schema)$`)

// mediaOpaque is whether the member name of the object at path, whose `type` is kind, holds data and no media: a schema,
// or the arguments of a Messages tool call.
func mediaOpaque(path, name, kind string) bool {
	switch name {
	case "input":
		return strings.HasPrefix(path, "/messages/") && strings.HasSuffix(kind, "tool_use")
	case "input_schema", "parameters", "schema":
		return stackMediaSchema.MatchString(path + "/" + name)
	}
	return false
}

// remoteMediaAddress is whether a media member's text is an address to fetch: it has a scheme other than `data`. Text
// without one is inline base64, which some vendors take as it is.
func remoteMediaAddress(text string) bool {
	scheme, _, found := strings.Cut(strings.TrimLeftFunc(text, func(r rune) bool { return r <= ' ' }), ":")
	return found && !strings.EqualFold(scheme, "data")
}

// walkRemoteMedia calls see with the path and text of each address a vendor would fetch in value, in document order, until
// see answers false; it answers whether it saw them all.
func walkRemoteMedia(path string, value jsontext.Value, see func(path, address string) bool) bool {
	if items, ok := elementsOf(value); ok {
		for index, item := range items {
			if !walkRemoteMedia(path+"/"+strconv.Itoa(index), item, see) {
				return false
			}
		}
		return true
	}
	object, ok := objectOf(value)
	if !ok {
		return true
	}
	kind, _ := stringOf(object.members["type"])
	if address, ok := stringOf(object.members["url"]); ok && kind == "url" && remoteMediaAddress(address) && !see(path+"/url", address) {
		return false
	}
	for _, name := range object.names {
		if mediaOpaque(path, name, kind) {
			continue
		}
		child := path + "/" + pointerToken(name)
		if stackMediaMembers[name] && !walkMediaMember(child, object.members[name], see) {
			return false
		}
		if !walkRemoteMedia(child, object.members[name], see) {
			return false
		}
	}
	return true
}

// walkMediaMember is walkRemoteMedia at a stackMediaMembers member: its text, its `url`, or each of a list of them.
func walkMediaMember(path string, value jsontext.Value, see func(path, address string) bool) bool {
	if address, ok := stringOf(value); ok {
		return !remoteMediaAddress(address) || see(path, address)
	}
	if object, ok := objectOf(value); ok {
		address, ok := stringOf(object.members["url"])
		return !ok || !remoteMediaAddress(address) || see(path+"/url", address)
	}
	items, _ := elementsOf(value)
	for index, item := range items {
		if !walkMediaMember(path+"/"+strconv.Itoa(index), item, see) {
			return false
		}
	}
	return true
}

// addedRemoteMedia is the path of the first address in the forwarded member at path that the customer's body does not
// name as media, or "". One in an earlier turn the relay put before the customer's own items is noted instead
// (restoredMedia): errStackRestoredMedia.
func (c *stackChecker) addedRemoteMedia(path string, forwarded jsontext.Value) string {
	refused, restored := "", -1
	walkRemoteMedia(path, forwarded, func(at, address string) bool {
		if c.receivedMedia == nil {
			c.receivedMedia = map[string]bool{}
			for name, member := range c.received.members {
				walkRemoteMedia("/"+pointerToken(name), member, func(_, address string) bool { c.receivedMedia[address] = true; return true })
			}
		}
		if c.receivedMedia[address] {
			return true
		}
		if restored < 0 {
			restored = c.restoredItems(path, forwarded)
		}
		if rest, ok := strings.CutPrefix(at, "/input/"); ok {
			item, _, _ := strings.Cut(rest, "/")
			if index, err := strconv.Atoi(item); err == nil && index < restored {
				c.restoredMedia = true
				return true
			}
		}
		refused = at
		return false
	})
	return refused
}

// errStackRestoredMedia refuses an added address without naming a path, so that it is no violation of the relay's
// (relay-ejection.md section 1): the customer continued a response, and the relay put the earlier turns it keeps in place
// of `previous_response_id`, as the standard tells it to. An earlier turn's address reads the same as one the relay made
// up, so it does not go out either.
var errStackRestoredMedia = stackCheckErr(stackPartForwarded, "an earlier turn put into input names media by an address the request does not have")

// restoredItems is how many items of the forwarded member at path are earlier turns: with `previous_response_id` taken
// out of a Responses body, those of `/input` before the customer's own, which stay last.
func (c *stackChecker) restoredItems(path string, forwarded jsontext.Value) int {
	id, ok := stringOf(c.received.members["previous_response_id"])
	if path != "/input" || c.protocol != protocolOpenAIResponses || !ok || id == "" || !c.continuationRemoved {
		return 0
	}
	items, _ := elementsOf(forwarded)
	own := 0
	if input := c.received.members["input"]; input != nil {
		own = 1
		if list, ok := elementsOf(input); ok {
			own = len(list)
		}
	}
	return max(len(items)-own, 0)
}
