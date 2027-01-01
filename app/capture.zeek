# SPDX-License-Identifier: GPL-3.0-or-later
# Prints one JSON line per connection: every 5 s while open, and once at the end.
# Writes no log files. Byte counts are cumulative for the connection.
@load base/protocols/conn/polling

redef ignore_checksums = T;   # outgoing checksums are filled in by the network card

type Line: record {
	kind: string; uid: string; proto: string;
	a: addr; ap: count; b: addr; bp: count;
	ab: count; bb: count; name: string; src: string; done: bool;
};
type Health: record { kind: string; received: count; dropped: count; };

# Unbuffered: through a pipe, plain print holds lines back until 4 KB has piled up.
global out = open("/dev/stdout");

# Last name each device looked up for an address.
global looked_up: table[addr, addr] of string &write_expire=1day;

function emit(c: connection, done: bool)
	{
	local name = ""; local src = "unknown";
	if ( c?$ssl && c$ssl?$server_name )
		{ name = c$ssl$server_name; src = "handshake"; }
	else if ( c?$quic && c$quic?$server_name )
		{ name = c$quic$server_name; src = "handshake"; }
	else if ( c?$http && c$http?$host )
		{ name = c$http$host; src = "handshake"; }
	else if ( [c$id$orig_h, c$id$resp_h] in looked_up )
		{ name = looked_up[c$id$orig_h, c$id$resp_h]; src = "dns"; }
	local ab = c$orig?$num_bytes_ip ? c$orig$num_bytes_ip : 0;
	local bb = c$resp?$num_bytes_ip ? c$resp$num_bytes_ip : 0;
	print out, to_json(Line($kind="flow", $uid=c$uid, $proto=cat(get_port_transport_proto(c$id$resp_p)),
		$a=c$id$orig_h, $ap=port_to_count(c$id$orig_p), $b=c$id$resp_h, $bp=port_to_count(c$id$resp_p),
		$ab=ab, $bb=bb, $name=name, $src=src, $done=done));
	}

function poll(c: connection, cnt: count): interval
	{ emit(c, F); return 5sec; }

event new_connection(c: connection)
	{ ConnPolling::watch(c, poll, 0, 5sec); }

event connection_state_remove(c: connection) &priority=-10
	{ emit(c, T); }

# Report a website as soon as its name is known, so a block can follow it to a new address.
event ssl_extension_server_name(c: connection, is_client: bool, names: string_vec) &priority=-10
	{ if ( is_client ) emit(c, F); }

function remember(c: connection, ip: addr)
	{
	if ( c?$dns && c$dns?$query )
		looked_up[c$id$orig_h, ip] = c$dns$query;
	}
event dns_A_reply(c: connection, msg: dns_msg, ans: dns_answer, a: addr)    { remember(c, a); }
event dns_AAAA_reply(c: connection, msg: dns_msg, ans: dns_answer, a: addr) { remember(c, a); }

event health()
	{
	local s = get_net_stats();
	print out, to_json(Health($kind="health", $received=s$pkts_recvd, $dropped=s$pkts_dropped));
	schedule 60sec { health() };
	}
event zeek_init() &priority=-100
	{
	local ids: set[Log::ID] = set();
	for ( id in Log::active_streams ) add ids[id];
	for ( i in ids ) Log::disable_stream(i);
	set_buf(out, F);
	event health();
	}
