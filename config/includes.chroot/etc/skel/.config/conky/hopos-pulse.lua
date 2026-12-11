-- hopOS — fond vivant : anneaux qui pulsent selon l'activité réseau,
-- couleur selon le mode (calme cyan, mission orange, alerte rouge).
require 'cairo'
pcall(require, 'cairo_xlib')

local last_bytes, last_t, energy, phase = nil, nil, 0, 0
local COLORS = { calme = {0.133, 0.827, 0.933}, mission = {0.961, 0.620, 0.043}, alerte = {0.957, 0.247, 0.369} }

local function read_mode()
  local f = io.open(os.getenv('HOME') .. '/.config/hopos/mode', 'r')
  if not f then return 'calme' end
  local m = f:read('*l') or 'calme'
  f:close()
  return COLORS[m] and m or 'calme'
end

local function net_bytes()
  local f = io.open('/proc/net/dev', 'r')
  if not f then return 0 end
  local total = 0
  for line in f:lines() do
    local iface, rx, tx = line:match('^%s*([%w%.%-_]+):%s*(%d+)%s+%d+%s+%d+%s+%d+%s+%d+%s+%d+%s+%d+%s+%d+%s+(%d+)')
    if iface and iface ~= 'lo' then total = total + tonumber(rx) + tonumber(tx) end
  end
  f:close()
  return total
end

function conky_hopos_pulse()
  if conky_window == nil then return end
  local now = os.clock() + os.time()
  local bytes = net_bytes()
  if last_bytes then
    local rate = (bytes - last_bytes) / math.max(0.05, now - last_t)    -- octets/s
    local target = math.min(1, math.log(1 + rate / 2048) / 8)           -- 0..1, échelle log
    energy = energy + (target - energy) * 0.15
  end
  last_bytes, last_t = bytes, now
  phase = phase + 0.04 + energy * 0.25

  local cs = cairo_xlib_surface_create(conky_window.display, conky_window.drawable,
                                       conky_window.visual, conky_window.width, conky_window.height)
  local cr = cairo_create(cs)
  local c = COLORS[read_mode()]
  local cx, cy = conky_window.width / 2, conky_window.height / 2
  local base = math.min(cx, cy) * 0.55

  for i = 0, 3 do
    local p = (phase / 2 + i / 4) % 1                  -- onde qui s'éloigne du noyau
    local r = base * (0.6 + p * 0.9)
    cairo_set_source_rgba(cr, c[1], c[2], c[3], (1 - p) * (0.10 + energy * 0.35))
    cairo_set_line_width(cr, 1.5 + energy * 2.5)
    cairo_arc(cr, cx, cy, r, 0, 2 * math.pi)
    cairo_stroke(cr)
  end
  -- Arc de « scan » tournant
  cairo_set_source_rgba(cr, c[1], c[2], c[3], 0.35 + energy * 0.4)
  cairo_set_line_width(cr, 3)
  cairo_arc(cr, cx, cy, base * 0.78, phase, phase + 0.9 + energy)
  cairo_stroke(cr)

  cairo_destroy(cr)
  cairo_surface_destroy(cs)
end
