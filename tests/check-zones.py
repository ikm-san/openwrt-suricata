#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the service's queue generator without changing any firewall."""
from pathlib import Path
import subprocess as sp
import tempfile
import re

files = Path(__file__).resolve().parents[1] / 'suricata-ips/files'
src = (files/'prepare').read_text()
helpers = (files/'common').read_text()
safe = helpers[helpers.index('safe_iface() {'):].split('\n}',1)[0] + '\n}\n'
scope = src[src.index("lan='' wan=''"):src.index('config_get policy main')]
queue = src[src.index('config_get_bool inspect_router_dns'):src.index('nft -c -f')]
runtime = src[src.index('if [ "$mode" = ids ];'):src.index('fi\n',src.index('if [ "$mode" = ids ];'))+3]
mock = r'''
set -e
IPS_TABLE=inspection IPS_RUN=. gen=gen rules_count=2
config_get() {
    case "$3" in
        lan_zone) zones=$selected;;
        inspection_mode) mode=$choice;;
        name) name=$2;;
        device) devices=;;
        subnet) subnets=;;
        network) if [ "$2" = wan ]; then nets='wan6 wanmap'; else nets=$2; fi;;
        client_ipv4) client=;;
        *) exit 88;;
    esac
}
config_load() { test "$1" = firewall; }
config_foreach() { for key in lan ln_iot ln_ai wan absent; do "$1" "$key"; done; }
config_list_foreach() {
    if [ "$2" = lan_interface ]; then "$3" br-lan; else "$3" wan; fi
}
network_get_device() {
    case "$2" in
        wan|wan6) value=wan;;
        wanmap) value=map-wanmap;;
        lan) value=br-lan;;
        ln_iot|ln_ai) value=br-$2;;
        *) return 1;;
    esac
    if [ "$1" = device ]; then device=$value; else dev=$value; fi
}
config_get_bool() { inspect_router_dns=1; }
selected=$1 choice=$2
'''
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    for dev in ['br-lan','br-ln_iot','br-ln_ai','wan','map-wanmap']:
        (root/dev).mkdir()
        (root/dev/'ifindex').touch()
    (root/'gen').mkdir()
    orig='drop tcp any any -> any any (sid:1;)\nalert udp any any -> any any (sid:2;)\n'
    (root/'gen/suricata.rules').write_text(orig)
    def generate(selection,mode='ips',ok=True):
        (root/'active.yaml').write_text('rule-files:\n  - suricata.rules\n')
        test=mock+safe+scope.replace('/sys/class/net/','./')+queue+runtime
        r=sp.run(['sh','-ec',test,'test',selection,mode],cwd=tmp)
        assert (r.returncode==0)==ok,(selection,mode,r.returncode)
        if not ok: return
        assert (root/'gen/suricata.rules').read_text()==orig
        if mode=='ids':
            assert (root/'alert.rules').read_text()==orig.replace('drop ','alert ')
            assert './alert.rules' in (root/'active.yaml').read_text()
        else:
            assert not (root/'alert.rules').exists()
        return (root/'queue.nft').read_text()
    for mode in ('ips','ids'):
        rules=generate('ln_iot',mode)
        assert 'br-lan' not in rules and 'br-ln_ai' not in rules
        for dev in ['wan','map-wanmap']:
            for srcdev,dst in [('br-ln_iot',dev),(dev,'br-ln_iot')]:
                assert rules.count(f'iifname "{srcdev}" oifname "{dst}"')==1
        assert len(re.findall(r'br-ln_iot.*port 53',rules))==4
    assert 'br-lan' in generate('') and 'br-ln_iot' not in generate('')
    assert 'br-ln_ai' in generate('ln_ai ln_iot') and 'br-lan' not in generate('ln_ai ln_iot')
    for item in ('wan','missing','ln_iot absent','lnmesh','lan*','ln_iot;lan'):
        generate(item,ok=False)
    generate('ln_iot','bad',False)
    print('PASS zone selection, both directions, WAN tunnel, DNS, IDS, IPS, legacy and missing zones')
