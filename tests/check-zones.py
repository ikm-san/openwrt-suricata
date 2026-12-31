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
__network_ifstatus() {
    [ -z "$2" ] && [ -n "$3" ] || return 1
    [ -n "$live" ] || return 1
    export "$1=$live"
}
selected=$1 choice=$2 live=$3
'''
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    for dev in ['br-lan','br-ln_iot','br-ln_ai','wan','map-wanmap','ds-wan6_4','map-wan6_4','ipip6-fixed']:
        (root/dev).mkdir()
        (root/dev/'ifindex').touch()
    (root/'gen').mkdir()
    orig='drop tcp any any -> any any (sid:1;)\nalert udp any any -> any any (sid:2;)\n'
    (root/'gen/suricata.rules').write_text(orig)
    def generate(selection,mode='ips',ok=True,live=''):
        (root/'active.yaml').write_text('rule-files:\n  - suricata.rules\n')
        test=mock+safe+scope.replace('/sys/class/net/','./')+queue+runtime
        r=sp.run(['sh','-ec',test,'test',selection,mode,live],cwd=tmp)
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
        # Dynamic networks can inherit the WAN zone without UCI network entries.
        for tunnel in ('ds-wan6_4', 'map-wan6_4', 'ipip6-fixed'):
            dynamic=generate('ln_iot',mode,live=f'wan {tunnel} map-wanmap {tunnel}')
            assert 'br-lan' not in dynamic and 'br-ln_ai' not in dynamic
            for dev in ('wan','map-wanmap',tunnel):
                for a,b in [('br-ln_iot',dev),(dev,'br-ln_iot')]:
                    assert dynamic.count(f'iifname "{a}" oifname "{b}"')==1, ('missing dynamic WAN',dev)
        assert 'ds-wan6_4' not in generate('ln_iot',mode)
    generate('ln_iot',live='br-ln_iot',ok=False)
    generate('ln_iot',live='wan *',ok=False)
    assert 'ipip6-fixed' not in generate('ln_iot',live='removed')
    assert 'ds-wan6_4' not in generate('',live='ds-wan6_4')
    assert 'br-lan' in generate('') and 'br-ln_iot' not in generate('')
    assert 'br-ln_ai' in generate('ln_ai ln_iot') and 'br-lan' not in generate('ln_ai ln_iot')
    for item in ('wan','missing','ln_iot absent','lnmesh','lan*','ln_iot;lan'):
        generate(item,ok=False)
    generate('ln_iot','bad',False)
    both=generate('ln_ai ln_iot')
    for z in ('ln_ai','ln_iot'):
        assert both.count('add counter inet inspection zone_'+z+'\\n'.replace('\\n','\n'))==1
        lines=[l for l in both.splitlines() if f'counter name "zone_{z}"' in l]
        assert len(lines)==4 and all(f'"br-{z}"' in l and ' queue num ' in l for l in lines)
    assert 'zone_' not in generate('')
    for z in ('lnsai','lnsiot','lan lan','ln_iot ln_iot'):
        if ' ' not in z: generate(z,ok=False)
    print('PASS zone selection, both directions, explicit and dynamic WAN tunnels, DNS, IDS, IPS, legacy and missing zones')
