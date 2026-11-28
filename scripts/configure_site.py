#!/usr/bin/env python3
"""Create a fresh deployment copy outside Git; no SSH, credentials or live edits."""
import argparse,ipaddress,re,shutil
from pathlib import Path

SOURCE=Path(__file__).resolve().parents[1]

def build(output,production_ip,sandbox_ip,allowed_network,production_host='wazuh',sandbox_host='WazuhSandbox',operator_user='auditor-bot',approval_bot='ExampleApprovalBot',report_bot='ExampleReportBot',source=SOURCE):
    source=Path(source).resolve();output=Path(output).resolve()
    if output==source or source in output.parents or output in source.parents:raise ValueError('Output must be outside the source repository')
    if output.exists():raise ValueError('Output already exists; choose a fresh directory')
    manager=ipaddress.IPv4Address(production_ip);lab=ipaddress.IPv4Address(sandbox_ip);network=ipaddress.IPv4Network(allowed_network,strict=True)
    if manager==lab or manager not in network or not network.is_private or any(x.is_loopback or x.is_multicast or x.is_unspecified for x in (manager,lab)):raise ValueError('Different hosts and a local allowed network containing the manager are required')
    for hostname in (production_host,sandbox_host):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,62}',hostname):raise ValueError('Invalid hostname')
    if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}',operator_user):raise ValueError('Invalid operator user')
    for bot in (approval_bot,report_bot):
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{4,31}',bot):raise ValueError('Invalid bot username')
    mapping={'192.0.2.15':str(manager),'192.0.2.44':str(lab),'192.0.2.0/24':str(network),
             '192.0.2.20':str(manager),'WazuhSandbox':sandbox_host,'ExampleApprovalBot':approval_bot,'ExampleReportBot':report_bot}
    paths=[]
    for folder in ('modules','tests','docs','deployment','examples','legacy','scripts'):
        paths.extend(p for p in (source/folder).rglob('*') if p.is_file() and '__pycache__' not in p.parts)
    paths.extend(source/name for name in ('ai_worker.py','audit_v04.py','README.md','SECURITY.md','requirements.txt') if (source/name).exists())
    output.mkdir(parents=True,mode=0o700)
    for path in paths:
        relative=path.relative_to(source);text=path.read_text(encoding='utf-8')
        for old,new in mapping.items():
            for left,right in ((old.replace('.','\\.'),new.replace('.','\\.')),(old,new)):
                text=text.replace(left,right)
        text=re.sub(r'(?<![A-Za-z0-9_-])auditor-bot(?![A-Za-z0-9_-])',lambda m:operator_user,text)
        text=text.replace("socket.gethostname()!='wazuh'", "socket.gethostname()!="+repr(production_host))
        target=output/relative;target.parent.mkdir(parents=True,exist_ok=True,mode=0o700);target.write_text(text,encoding='utf-8',newline='\n')
    return len(paths)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('production-ip','sandbox-ip','allowed-network'):p.add_argument('--'+name,required=True)
    p.add_argument('--production-host',default='wazuh');p.add_argument('--sandbox-host',default='WazuhSandbox');p.add_argument('--operator-user',default='auditor-bot');p.add_argument('--approval-bot',default='ExampleApprovalBot');p.add_argument('--report-bot',default='ExampleReportBot');p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();count=build(**vars(a));print('Created deployment copy:',a.output,'files:',count,'No live service or Wazuh configuration changed.')

if __name__=='__main__':main()
