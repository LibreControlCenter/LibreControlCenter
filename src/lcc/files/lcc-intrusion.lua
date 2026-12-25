-- Managed by LibreControlCenter. HOME_NET stands in home.lua: the addresses
-- the provider gives out change.
include '/var/run/lcc-intrusion/home.lua'
EXTERNAL_NET = '!$HOME_NET'
include '/etc/snort/snort.lua'
port_scan = nil
alert_syslog = { level = 'info', facility = 'daemon' }
-- The same thing from the same address is one line in five minutes.
-- 24017 is what "Test the detection" sets off, which may be tried twice in a row.
event_filter =
{
    { gid = 1, sid = 0, type = 'limit', track = 'by_src', count = 1, seconds = 300 },
    { gid = 1, sid = 24017, type = 'limit', track = 'by_src', count = 1, seconds = 1 },
}
ips = { mode = 'inline', variables = default_variables, rules = [[ include /var/run/lcc-intrusion/rules ]] }
daq = { module_dirs = { '/usr/lib/daq' }, inputs = { '61' },
	modules = { { name = 'nfq', mode = 'inline', variables = { 'queue_maxlen=2048', 'fail_open' } } } }
