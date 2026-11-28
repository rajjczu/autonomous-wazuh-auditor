#!/usr/bin/env python3
"""Offline publication guard. Reports paths/rule IDs, never matched secret values."""
import argparse,ast,ipaddress,json,re
from pathlib import Path

RULES=(
 ('google-api-key',r'AIza[0-9A-Za-z_-]{35}'),
 ('telegram-bot-token',r'\b\d{8,13}:[A-Za-z0-9_-]{30,}\b'),
 ('github-token',r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{35,})\b'),
 ('slack-token',r'\bxox[baprs]-[A-Za-z0-9-]{20,}\b'),
 ('aws-access-key',r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
 ('private-key',r'-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----'),
 ('url-password',r'(?:https?|ssh)://[^/\s:@]+:[^/\s@]+@'),
 ('bearer-literal',r'\bBearer\s+[A-Za-z0-9_./=-]{24,}'),
 ('private-workstation-path',r'[A-Za-z]:[\\/](?:Users|Documents)[\\/][^\s\"\']+'),
)
RUNTIME_DIRS={'database','backups','reports','proposals','ssh','config','outputs','work'}
SECRET_NAME=re.compile(r'(?:password|passwd|api_?key|bot_?token|secret|access_?token)',re.I)
ALLOWED_SUFFIXES={'.py','.md','.json','.example','.service','.timer','.socket','.conf','.html','.css','.js','.yml','.yaml','.toml','.txt'}

def scan_text(text,name):
    findings=[]
    def finding(rule,line=1):
        value={'path':name,'line':line,'rule':rule}
        if value not in findings:findings.append(value)
    for rule,pattern in RULES:
        for match in re.finditer(pattern,text):finding(rule,text.count('\n',0,match.start())+1)
    normalized=text.replace('\\.','.')
    for match in re.finditer(r'\b(?:\d{1,3}\.){3}\d{1,3}\b',normalized):
        try:address=ipaddress.ip_address(match.group())
        except ValueError:continue
        private=any(address in network for network in (ipaddress.ip_network((0x0A000000,8)),ipaddress.ip_network((0xAC100000,12)),ipaddress.ip_network((0xC0A80000,16))))
        if private:finding('private-network-address',normalized.count('\n',0,match.start())+1)
    if name.endswith(('.json','.json.example')):
        try:data=json.loads(text)
        except ValueError:finding('invalid-json');return findings
        def inspect(value):
            if isinstance(value,dict):
                for key,item in value.items():
                    if SECRET_NAME.search(key) and isinstance(item,str) and item:finding('nonempty-credential-config')
                    inspect(item)
            elif isinstance(value,list):
                for item in value:inspect(item)
        inspect(data)
    if name.endswith(('.py','.py.example')):
        try:tree=ast.parse(text)
        except SyntaxError:finding('python-syntax-error');return findings
        def check(key,value,line):
            if not SECRET_NAME.search(str(key)) or not isinstance(value,ast.Constant) or not isinstance(value.value,str) or not value.value:return
            word=value.value
            if '/tests/' in '/'+name and (word.upper().startswith(('FAKE','FIXTURE','TEST','PRIVATE_SENTINEL','PUBLIC_FIXTURE')) or word in ('unused','key')):return
            finding('literal-credential-assignment',line)
        for node in ast.walk(tree):
            if isinstance(node,ast.Assign):
                for target in node.targets:
                    if isinstance(target,ast.Name):check(target.id,node.value,node.lineno)
            elif isinstance(node,ast.Dict):
                for key,value in zip(node.keys,node.values):
                    if isinstance(key,ast.Constant) and isinstance(key.value,str):check(key.value,value,node.lineno)
    return findings

def scan(root):
    root=Path(root).resolve();findings=[];count=0;total=0
    for path in sorted(root.rglob('*')):
        relative=path.relative_to(root)
        if '.git' in relative.parts or '__pycache__' in relative.parts:continue
        if path.is_symlink():findings.append({'path':relative.as_posix(),'line':1,'rule':'symlink'});continue
        if not path.is_file():continue
        name=relative.as_posix();count+=1
        if any(part in RUNTIME_DIRS for part in relative.parts[:-1]) or path.suffix.lower() in {'.key','.pem','.p12','.pfx','.db','.sqlite','.log','.jsonl','.ndjson','.zip'} or path.name.startswith(('.env','id_rsa','id_ed25519')):
            findings.append({'path':name,'line':1,'rule':'forbidden-private-or-runtime-file'});continue
        if path.suffix not in ALLOWED_SUFFIXES and path.name not in ('.gitignore','.gitattributes'):
            findings.append({'path':name,'line':1,'rule':'unexpected-file-type'});continue
        raw=path.read_bytes();total+=len(raw)
        if len(raw)>2*1024*1024:findings.append({'path':name,'line':1,'rule':'oversized-source-file'});continue
        try:text=raw.decode('utf-8')
        except UnicodeDecodeError:findings.append({'path':name,'line':1,'rule':'binary-or-invalid-text'});continue
        findings.extend(scan_text(text,name))
    return {'status':'PASS' if not findings else 'FAIL','files_scanned':count,'bytes_scanned':total,'findings':findings,'scope':'Offline file/content checks; use an independent secret scanner and review Git history as well.'}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('directory',nargs='?',type=Path,default=Path('.'));parser.add_argument('--report',type=Path);args=parser.parse_args()
    report=scan(args.directory);output=json.dumps(report,ensure_ascii=False,indent=2)
    if args.report:args.report.write_text(output+'\n',encoding='utf-8')
    print(output);return 0 if report['status']=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())
