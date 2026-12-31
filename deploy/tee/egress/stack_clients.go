package main

import (
	"context"
	"io"
	"net/http"
	"slices"
	"time"
)

// Which clients an account takes. The console resolves each account's limit for every route it serves and pushes the
// result with the account table; the lane names the request's client class with the registration. Egress compares the
// two before a vendor is dialed, and knows no rule of its own. It never reads a class from the relay's call.
//
//   - A call on an account that does not take the client is answered stack_account_client_refused. It is no attempt: it
//     takes no attempt number, counts toward no attempts_max and rests nothing, so a call on an account that does take
//     the client still goes. Its feed record has no number and enters no receipt.
//   - One request has at most stackClientRefusalsMax of them. Past that a call on such an account is answered as one past
//     attempts_max, without a record.
//   - A registration without a class is of an unknown client, which only an account open to every client takes.

const (
	// stackClientUnknown is the class of a client the entry did not confirm.
	stackClientUnknown = "unknown"
	// stackClientRefusalsMax bounds a request's client refusals, and with them its feed.
	stackClientRefusalsMax = 16
	// stackClientsMax and stackClientRoutesMax bound an account's list and its routes with a list of their own.
	stackClientsMax      = 64
	stackClientRoutesMax = 4096
	// stackClientHoursKept is how many closed hours of refusals egress keeps for each account.
	stackClientHoursKept = 24
	// stackClientCallersMax bounds the callers looked at for the container's list of resting accounts.
	stackClientCallersMax = 256
	stackHourMS           = int64(time.Hour / time.Millisecond)
)

// clientRoute is a route as the console names it: the protocol and the customer's model.
type clientRoute struct{ protocol, model string }

// clientLimit is the clients an account takes: every one, or exactly those listed (none when the list is empty).
type clientLimit struct {
	restricted bool
	clients    []string
}

func (l clientLimit) admits(class string) bool {
	return !l.restricted || slices.Contains(l.clients, class)
}

// stackCaller is a request as the limits read it.
type stackCaller struct {
	class string
	route clientRoute
}

// takes is whether the account takes the caller: the route's own limit when it has one, else the account's.
func (a stackAccount) takes(caller stackCaller) bool {
	if limit, own := a.routeClients[caller.route]; own {
		return limit.admits(caller.class)
	}
	return a.clients.admits(caller.class)
}

// limitsClients is whether the account refuses any client on any route.
func (a stackAccount) limitsClients() bool { return a.clients.restricted || len(a.routeClients) > 0 }

// wireClientRoute is one route of an account whose limit differs from the account's own.
type wireClientRoute struct {
	Protocol        *string   `json:"protocol"`
	RequestedModel  *string   `json:"requested_model"`
	AcceptedClients *[]string `json:"accepted_clients"`
}

// parseClientLimit reads a list: none is every client. A class is an id of the client catalogue, so "unknown" is refused:
// an account open to unknown clients is open to all.
func parseClientLimit(list *[]string) (clientLimit, bool) {
	if list == nil {
		return clientLimit{}, true
	}
	if len(*list) > stackClientsMax {
		return clientLimit{}, false
	}
	for i, class := range *list {
		if !validClientClass(class) || class == stackClientUnknown || slices.Contains((*list)[:i], class) {
			return clientLimit{}, false
		}
	}
	return clientLimit{restricted: true, clients: *list}, true
}

// parseClientLimits sets the account's limits from its row, false when a list or a route is not well formed.
func (a *stackAccount) parseClientLimits(row wireAccount) bool {
	limit, ok := parseClientLimit(row.AcceptedClients)
	if !ok || len(row.RouteAcceptedClients) > stackClientRoutesMax {
		return false
	}
	a.clients = limit
	for _, route := range row.RouteAcceptedClients {
		if route.Protocol == nil || route.RequestedModel == nil || stackProtocolRoutes[*route.Protocol] == nil || !validModelID(*route.RequestedModel) {
			return false
		}
		limit, ok := parseClientLimit(route.AcceptedClients)
		key := clientRoute{*route.Protocol, *route.RequestedModel}
		if _, twice := a.routeClients[key]; !ok || twice {
			return false
		}
		if a.routeClients == nil {
			a.routeClients = map[clientRoute]clientLimit{}
		}
		a.routeClients[key] = limit
	}
	return true
}

// validClientClass is a client id's form (@gray/lane-wire client-class.ts): 1-64 lower-case letters, digits and dashes, no
// dash first. An id this VM does not know is taken: the entry and the console may know one first.
func validClientClass(class string) bool {
	if class == "" || len(class) > 64 || class[0] == '-' {
		return false
	}
	for i := 0; i < len(class); i++ {
		if c := class[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// callVerdict is what a relay call may do, by the counts of its request.
type callVerdict int

const (
	// callCounted: one of the attemptsMax calls. It holds a check slot until finishCheck.
	callCounted callVerdict = iota
	// callExceeded: past attempts_max. It leaves no record.
	callExceeded
	// callClientRefused: the account does not take the client.
	callClientRefused
	// callClientsExceeded: the same, past stackClientRefusalsMax. It leaves no record.
	callClientsExceeded
)

// feedClientRefused is a call refused for its client. It has no number: the entry keeps it out of the attempts.
type feedClientRefused struct {
	T         string `json:"t"`
	AccountID string `json:"account_id"`
}

// admitCall takes a call in one step: attempts_max first, then the client, then the count. refused is the account that does
// not take the client, "" for none. Calls at the same time cannot pass a bound together.
func (req *stackRequest) admitCall(refused string) callVerdict {
	req.mu.Lock()
	defer req.mu.Unlock()
	if req.calls >= req.attemptsMax {
		return callExceeded
	}
	if refused == "" {
		req.calls++
		return callCounted
	}
	if req.clientRefusals >= stackClientRefusalsMax {
		return callClientsExceeded
	}
	req.clientRefusals++
	req.putLocked(true, feedClientRefused{T: "client_refused", AccountID: refused})
	return callClientRefused
}

// clientHours counts an account's client refusals by hour, the newest last.
type clientHours []stackClientHour

// stackClientHour is one hour's refusals (S37's answer lists the closed ones).
type stackClientHour struct {
	HourMS int64  `json:"hour_ms"`
	Count  uint64 `json:"count"`
}

// unusedSinceRefusal is whether the account's last call was refused for its client: no attempt of any kind on it since, and
// none in flight. Software that sets an account aside after a refusal leaves it so; one that still uses it clears it with
// its next attempt, however busy it is.
func (h *stackHealth) unusedSinceRefusal(account string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.accounts[account]
	return h.refusedLast[account] && (a == nil || a.inFlight == 0)
}

// clientRefused counts a refusal in the account's hour.
func (h *stackHealth) clientRefused(account string) {
	nowMS := h.now().UnixMilli()
	hour := nowMS - nowMS%stackHourMS
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, listed := h.table[account]; !listed {
		return
	}
	h.refusedLast[account] = true
	hours := h.clientHours[account]
	if n := len(hours); n > 0 && hours[n-1].HourMS >= hour {
		hours[n-1].Count++
		return
	}
	hours = append(hours, stackClientHour{HourMS: hour, Count: 1})
	h.clientHours[account] = slices.Clone(hours[max(0, len(hours)-stackClientHoursKept-1):])
}

// closedClientHoursLocked are the account's hours that ended, within the last stackClientHoursKept. The hour that runs is
// left out: a count that moves with one request would tell when it came.
func (h *stackHealth) closedClientHoursLocked(account string, nowMS int64) []stackClientHour {
	hour := nowMS - nowMS%stackHourMS
	closed := []stackClientHour{}
	for _, entry := range h.clientHours[account] {
		if entry.HourMS < hour && entry.HourMS >= hour-stackClientHoursKept*stackHourMS {
			closed = append(closed, entry)
		}
	}
	return closed
}

// callersLocked are the callers the limits of a group's accounts tell apart: each class a list names and the unknown one,
// on each route with a limit of its own and on any other. One caller when no account of the group has a limit; none and
// false when there are more than stackClientCallersMax.
func (h *stackHealth) callersLocked(group proxyGroup) ([]stackCaller, bool) {
	classes, routes := []string{stackClientUnknown}, []clientRoute{{}}
	add := func(limit clientLimit) {
		for _, class := range limit.clients {
			if !slices.Contains(classes, class) {
				classes = append(classes, class)
			}
		}
	}
	for _, id := range h.groups[group] {
		row := h.table[id]
		add(row.clients)
		for route, limit := range row.routeClients {
			add(limit)
			if !slices.Contains(routes, route) {
				routes = append(routes, route)
			}
		}
	}
	if len(classes)*len(routes) > stackClientCallersMax {
		return nil, false
	}
	callers := make([]stackCaller, 0, len(classes)*len(routes))
	for _, class := range classes {
		for _, route := range routes {
			callers = append(callers, stackCaller{class, route})
		}
	}
	return callers, true
}

// stackDropBodyWait bounds how long dropBody reads.
const stackDropBodyWait = 30 * time.Second

// dropBody reads a refused call's body to its end and keeps none of it, so nothing is taken from a budget. An answer with
// a large body still unread closes the connection, and the relay's software can then see a broken call in place of the
// refusal. It ends at limit bytes, after stackDropBodyWait, and with the rid.
func dropBody(ctx context.Context, controller *http.ResponseController, body io.Reader, limit int64) {
	_ = controller.SetReadDeadline(time.Now().Add(stackDropBodyWait))
	cut := cutBodyReadOn(ctx, controller.SetReadDeadline)
	_, _ = io.Copy(io.Discard, io.LimitReader(body, limit))
	if !cut.finish() {
		_ = controller.SetReadDeadline(time.Time{})
	}
}

// clientRefusalStatus is the status of stack_account_client_refused. Every relay's software gets the same one. It is
// chosen by a run against the relays' own images; 429 stands until then.
const clientRefusalStatus = http.StatusTooManyRequests
