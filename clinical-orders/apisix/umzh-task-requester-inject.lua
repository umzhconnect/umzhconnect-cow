-- umzh-task-requester-inject.lua
-- Sets requester=<value> on the query of a Task search, so the FHIR server returns
-- only the caller's Tasks. OPA decides the value: its decision carries it as the
-- x-umzh-requester header, which the opa plugin (send_headers_upstream) sets from
-- OPA's answer. No value means OPA gave no filter, so the search is refused
-- rather than forwarded unfiltered.
--
-- No proxy-rewrite runs on this route, so APISIX forwards the request's own URI
-- args upstream, and set_uri_args re-encodes the value for the query string.
local core = require("apisix.core")

local _M = {
  version  = 0.2,
  priority = 999,   -- after opa (2001)
  name     = "umzh-task-requester-inject",
  schema   = { type = "object", properties = {} },
}

-- Only OPA may set the header: drop any value the client sent before the opa
-- plugin runs (access phase), so a route without send_headers_upstream still
-- fails closed.
function _M.rewrite(conf, ctx)
  core.request.set_header(ctx, "x-umzh-requester", nil)
  ctx.headers = nil
end

function _M.access(conf, ctx)
  local requester = core.request.header(ctx, "x-umzh-requester")
  if not requester or requester == "" then
    return 403
  end
  core.request.set_header(ctx, "x-umzh-requester", nil)
  local args = ngx.req.get_uri_args()
  args.requester = requester   -- replaces any requester the client sent
  ngx.req.set_uri_args(args)
end

return _M
