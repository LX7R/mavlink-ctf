-- mavlink_ctf.lua -- a self-contained MAVLink dissector for this range.
--
-- Wireshark does not ship a MAVLink dissector (check: tshark -G protocols |
-- grep -i mav). Without one, every frame in pcaps/ shows up as "UDP ... Data"
-- and the captures are unreadable, which defeats the point of recording them.
--
-- The official route is to generate a dissector from the dialect XML
-- (mavgen --lang=WLua) or to install the one that ships with mavsniff. Both
-- produce thousands of lines covering every message in the dialect. This file
-- is the opposite trade: ~200 lines covering only the messages this range
-- actually sends, hand-written so you can read the frame format off it.
--
-- MAVLink v1 frame:
--   FE | LEN | SEQ | SYSID | COMPID | MSGID | payload[LEN] | CRC16
-- MAVLink v2 frame:
--   FD | LEN | INCOMPAT | COMPAT | SEQ | SYSID | COMPID | MSGID[3] |
--      payload[LEN] | CRC16 | signature[13] if INCOMPAT & 0x01
--
-- The payload field order is NOT the order in the message definition: the
-- generator sorts fields by width, widest first. That is why COMMAND_LONG puts
-- seven floats before the uint16 command, and it is the single most common
-- reason a hand-rolled parser reads garbage.
--
-- Load it:  tshark -X lua_script:wireshark/mavlink_ctf.lua -r pcaps/x.pcap
--           wireshark -X lua_script:wireshark/mavlink_ctf.lua pcaps/x.pcap
--   or copy into ~/.local/lib/wireshark/plugins/ to have it always on.

local mav = Proto("mavlink_ctf", "MAVLink (CTF range)")

local MSG_NAMES = {
  [0]   = "HEARTBEAT",
  [1]   = "SYS_STATUS",
  [20]  = "PARAM_REQUEST_READ",
  [21]  = "PARAM_REQUEST_LIST",
  [22]  = "PARAM_VALUE",
  [23]  = "PARAM_SET",
  [24]  = "GPS_RAW_INT",
  [30]  = "ATTITUDE",
  [33]  = "GLOBAL_POSITION_INT",
  [74]  = "VFR_HUD",
  [76]  = "COMMAND_LONG",
  [77]  = "COMMAND_ACK",
  [253] = "STATUSTEXT",
}

local MAV_CMD = {
  [16]  = "NAV_WAYPOINT",
  [20]  = "NAV_RETURN_TO_LAUNCH",
  [21]  = "NAV_LAND",
  [22]  = "NAV_TAKEOFF",
  [176] = "DO_SET_MODE",
  [246] = "PREFLIGHT_REBOOT_SHUTDOWN",
  [400] = "COMPONENT_ARM_DISARM",
}

local MAV_RESULT = {
  [0] = "ACCEPTED", [1] = "TEMPORARILY_REJECTED", [2] = "DENIED",
  [3] = "UNSUPPORTED", [4] = "FAILED", [5] = "IN_PROGRESS",
}

local MAV_SEVERITY = {
  [0] = "EMERGENCY", [1] = "ALERT", [2] = "CRITICAL", [3] = "ERROR",
  [4] = "WARNING", [5] = "NOTICE", [6] = "INFO", [7] = "DEBUG",
}

local f = {
  magic   = ProtoField.uint8("mavlink_ctf.magic", "Magic", base.HEX),
  len     = ProtoField.uint8("mavlink_ctf.len", "Payload length", base.DEC),
  seq     = ProtoField.uint8("mavlink_ctf.seq", "Sequence", base.DEC),
  sysid   = ProtoField.uint8("mavlink_ctf.sysid", "System ID", base.DEC),
  compid  = ProtoField.uint8("mavlink_ctf.compid", "Component ID", base.DEC),
  msgid   = ProtoField.uint24("mavlink_ctf.msgid", "Message ID", base.DEC),
  msgname = ProtoField.string("mavlink_ctf.msgname", "Message"),
  payload = ProtoField.bytes("mavlink_ctf.payload", "Payload"),
  crc     = ProtoField.uint16("mavlink_ctf.crc", "Checksum", base.HEX),
  -- decoded fields of interest
  command = ProtoField.uint16("mavlink_ctf.command", "MAV_CMD", base.DEC),
  param1  = ProtoField.float("mavlink_ctf.param1", "param1"),
  param2  = ProtoField.float("mavlink_ctf.param2", "param2"),
  param7  = ProtoField.float("mavlink_ctf.param7", "param7"),
  result  = ProtoField.uint8("mavlink_ctf.result", "MAV_RESULT", base.DEC),
  pname   = ProtoField.string("mavlink_ctf.param_id", "Parameter"),
  pvalue  = ProtoField.float("mavlink_ctf.param_value", "Value"),
  relalt  = ProtoField.int32("mavlink_ctf.relative_alt", "Relative alt (mm)"),
  armed   = ProtoField.bool("mavlink_ctf.armed", "Armed"),
  sev     = ProtoField.uint8("mavlink_ctf.severity", "Severity", base.DEC),
  text    = ProtoField.string("mavlink_ctf.text", "Text"),
  flagged = ProtoField.bool("mavlink_ctf.is_flag", "Carries a range flag"),
}
mav.fields = f

-- Payload decoders. Offsets are wire offsets inside the payload, i.e. already
-- in generator order (widest field first), not definition order.
local function decode(msgid, buf, tree, pinfo)
  local n = buf:len()

  if msgid == 76 and n >= 33 then                 -- COMMAND_LONG
    local cmd = buf(28, 2):le_uint()
    local p1, p2 = buf(0, 4):le_float(), buf(4, 4):le_float()
    local p7 = buf(24, 4):le_float()
    tree:add_le(f.param1, buf(0, 4))
    tree:add_le(f.param2, buf(4, 4))
    tree:add_le(f.param7, buf(24, 4))
    tree:add_le(f.command, buf(28, 2))
      :append_text(" (" .. (MAV_CMD[cmd] or "?") .. ")")
    local label = MAV_CMD[cmd] or ("CMD_" .. cmd)
    if cmd == 400 then
      label = label .. (p1 == 1 and " ARM" or " DISARM")
      if p2 == 21196 then
        label = label .. " [FORCE 21196]"
      end
    elseif cmd == 22 then
      label = label .. string.format(" alt=%.0f", p7)
    elseif cmd == 176 then
      label = label .. string.format(" mode=%.0f", p2)
    elseif cmd == 246 then
      local what = ({[1] = "REBOOT", [2] = "SHUTDOWN",
                     [3] = "REBOOT-BOOTLOADER"})[p1] or "no-op"
      label = label .. " [" .. what .. "]"
    end
    return label

  elseif msgid == 77 and n >= 3 then              -- COMMAND_ACK
    local cmd = buf(0, 2):le_uint()
    local res = buf(2, 1):uint()
    tree:add_le(f.command, buf(0, 2))
      :append_text(" (" .. (MAV_CMD[cmd] or "?") .. ")")
    tree:add(f.result, buf(2, 1))
      :append_text(" (" .. (MAV_RESULT[res] or "?") .. ")")
    return string.format("ACK %s -> %s", MAV_CMD[cmd] or cmd,
                         MAV_RESULT[res] or res)

  elseif (msgid == 23 or msgid == 22) and n >= 23 then  -- PARAM_SET/PARAM_VALUE
    local value = buf(0, 4):le_float()
    local name_off = (msgid == 23) and 6 or 8
    local name = buf(name_off, 16):stringz()
    tree:add_le(f.pvalue, buf(0, 4))
    tree:add(f.pname, buf(name_off, 16), name)
    return string.format("%s %s = %s", MSG_NAMES[msgid], name, tostring(value))

  elseif msgid == 0 and n >= 9 then               -- HEARTBEAT
    local base_mode = buf(6, 1):uint()
    local is_armed = bit.band(base_mode, 0x80) ~= 0
    tree:add(f.armed, buf(6, 1), is_armed)
    return "HEARTBEAT" .. (is_armed and " [ARMED]" or "")

  elseif msgid == 33 and n >= 28 then             -- GLOBAL_POSITION_INT
    local rel = buf(16, 4):le_int()
    tree:add_le(f.relalt, buf(16, 4))
    return string.format("GLOBAL_POSITION_INT alt=%.1f m", rel / 1000.0)

  elseif msgid == 253 and n >= 2 then             -- STATUSTEXT
    local sev = buf(0, 1):uint()
    local text = buf(1, n - 1):stringz()
    tree:add(f.sev, buf(0, 1))
      :append_text(" (" .. (MAV_SEVERITY[sev] or "?") .. ")")
    tree:add(f.text, buf(1, n - 1), text)
    local has_flag = string.find(text, "MAVCTF{", 1, true) ~= nil
    tree:add(f.flagged, buf(1, n - 1), has_flag)
    if has_flag then
      pinfo.cols.info:append(" ")
    end
    return string.format("STATUSTEXT [%s] %s", MAV_SEVERITY[sev] or sev, text)
  end

  return MSG_NAMES[msgid] or ("MSG_" .. msgid)
end

-- One datagram can carry several MAVLink frames back to back.
local function dissect_one(tvb, pinfo, tree, off)
  local magic = tvb(off, 1):uint()
  local v2 = (magic == 0xFD)
  local hdr = v2 and 10 or 6
  if tvb:len() - off < hdr + 2 then return 0 end

  local paylen = tvb(off + 1, 1):uint()
  local msgid, seq, sysid, compid, sig
  if v2 then
    local incompat = tvb(off + 2, 1):uint()
    seq, sysid, compid = tvb(off + 4, 1):uint(), tvb(off + 5, 1):uint(),
                         tvb(off + 6, 1):uint()
    msgid = tvb(off + 7, 3):le_uint()
    sig = (bit.band(incompat, 0x01) ~= 0) and 13 or 0
  else
    seq, sysid, compid = tvb(off + 2, 1):uint(), tvb(off + 3, 1):uint(),
                         tvb(off + 4, 1):uint()
    msgid = tvb(off + 5, 1):uint()
    sig = 0
  end

  local total = hdr + paylen + 2 + sig
  if tvb:len() - off < total then return 0 end

  local name = MSG_NAMES[msgid] or ("MSG_" .. msgid)
  local st = tree:add(mav, tvb(off, total),
                      string.format("MAVLink v%d  %s  sys%d/comp%d",
                                    v2 and 2 or 1, name, sysid, compid))
  st:add(f.magic, tvb(off, 1))
  st:add(f.len, tvb(off + 1, 1))
  st:add(f.seq, tvb(off + (v2 and 4 or 2), 1))
  st:add(f.sysid, tvb(off + (v2 and 5 or 3), 1))
  st:add(f.compid, tvb(off + (v2 and 6 or 4), 1))
  if v2 then
    st:add_le(f.msgid, tvb(off + 7, 3))
  else
    st:add(f.msgid, tvb(off + 5, 1))
  end
  st:add(f.msgname, tvb(off + (v2 and 7 or 5), v2 and 3 or 1), name)

  local label = name
  if paylen > 0 then
    local pbuf = tvb(off + hdr, paylen)
    st:add(f.payload, pbuf)
    label = decode(msgid, pbuf:tvb()(0), st, pinfo) or name
  end
  st:add_le(f.crc, tvb(off + hdr + paylen, 2))
  if sig > 0 then
    st:append_text("  [signed]")
  end
  st:append_text("  " .. label)
  return total, label
end

function mav.dissector(tvb, pinfo, tree)
  if tvb:len() < 8 then return 0 end
  local first = tvb(0, 1):uint()
  if first ~= 0xFE and first ~= 0xFD then return 0 end

  pinfo.cols.protocol = "MAVLink"
  local off, labels = 0, {}
  while off < tvb:len() - 8 do
    local magic = tvb(off, 1):uint()
    if magic ~= 0xFE and magic ~= 0xFD then break end
    local consumed, label = dissect_one(tvb, pinfo, tree, off)
    if consumed == 0 then break end
    off = off + consumed
    if label then labels[#labels + 1] = label end
  end
  pinfo.cols.info = table.concat(labels, " | ")
  return off
end

local udp = DissectorTable.get("udp.port")
udp:add(14550, mav)          -- the command link the range records
udp:add(14551, mav)          -- the telemetry downlink to the ground station
udp:add(14560, mav)          -- the vehicle behind the recorder
udp:add(14555, mav)          -- common ArduPilot/PX4 alternates
udp:add(18570, mav)
