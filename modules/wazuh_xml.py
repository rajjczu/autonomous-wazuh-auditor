"""Conservative Wazuh XML fragments, including regex text with escaped '<'."""
import re
from pathlib import Path
import xml.etree.ElementTree as ET

TEXT_TAGS = ('regex','prematch','program_name','match','field','pcre2','hostname')

def parse_text(text):
    text=re.sub(r'^\s*<\?xml\b.*?\?>','',text,count=1,flags=re.S)
    # Wazuh accepts comment text containing '--'; strict ElementTree does not.
    # Comments carry no decoder semantics and are never rewritten in source files.
    text=re.sub(r'<!--.*?-->','',text,flags=re.S)
    if re.search(r'<!DOCTYPE|<!ENTITY',text,re.I):
        raise ValueError('UNSAFE_XML_DECLARATION')
    # Wazuh files can contain multiple top-level nodes. Do not alter real XML tags.
    try:
        return ET.fromstring('<wrapper>'+text+'</wrapper>')
    except ET.ParseError:
        pattern=r'<!--.*?-->|(<(?:'+ '|'.join(TEXT_TAGS)+r')\b[^>]*>)(.*?)(</(?:'+ '|'.join(TEXT_TAGS)+r')\s*>)'
        def quote(m):
            if m[1] is None:return m[0]
            body=m[2]
            # Keep recognized entities; encode otherwise literal regex operators.
            body=re.sub(r'&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[0-9a-fA-F]+;)', '&amp;',body)
            body=body.replace('<','&lt;').replace('>','&gt;')
            return m[1]+body+m[3]
        return ET.fromstring('<wrapper>'+re.sub(pattern,quote,text,flags=re.S)+'</wrapper>')

def fragment(path):
    path=Path(path)
    if path.is_symlink() or path.stat().st_size>8*1024*1024:
        raise ValueError('UNSAFE_XML_FILE')
    return parse_text(path.read_text(encoding='utf-8-sig'))

def canonical_node(node):
    # Ignore layout only; regex whitespace and node order retain their meaning.
    text=node.text or ''
    if len(node) and not text.strip():text=''
    return (node.tag,tuple(sorted(node.attrib.items())),text,tuple(canonical_node(c) for c in node))

def decoder_blocks(text):
    # Mask comments with same-length spaces to preserve exact edit spans.
    masked=re.sub(r'<!--.*?-->',lambda m:' '*len(m[0]),text,flags=re.S)
    result=[]
    for m in re.finditer(r'<decoder\b[^>]*>.*?</decoder\s*>',masked,re.S):
        original=text[m.start():m.end()]
        root=parse_text(original)
        if len(root)!=1 or root[0].tag!='decoder':raise ValueError('INVALID_DECODER_BLOCK')
        result.append((m.start(),m.end(),root[0],original))
    if len(result)!=len(list(parse_text(text).iter('decoder'))):
        raise ValueError('INCOMPLETE_DECODER_PARSE')
    return result

def remove_redundant(source, reference):
    source_blocks=decoder_blocks(source)
    reference_nodes={canonical_node(n) for _,_,n,_ in decoder_blocks(reference)}
    removed=[]; chunks=[]; end=0
    for start,stop,node,original in source_blocks:
        if 'sysmon' in node.get('name','').lower() and canonical_node(node) in reference_nodes:
            chunks.append(source[end:start]);end=stop
            removed.append(node.get('name'))
    chunks.append(source[end:])
    output=''.join(chunks)
    expected=[canonical_node(n) for _,_,n,_ in source_blocks if not ('sysmon' in n.get('name','').lower() and canonical_node(n) in reference_nodes)]
    actual=[canonical_node(n) for _,_,n,_ in decoder_blocks(output)]
    if not removed or expected!=actual:
        raise ValueError('NON_REDUNDANT_CHANGE')
    return output,removed

def loaded_paths(wazuh, kind):
    cfg=fragment(wazuh/'etc/ossec.conf')
    sections=cfg.findall('./ossec_config/ruleset')
    if len(sections)!=1:raise ValueError('AMBIGUOUS_RULESET')
    section=sections[0]
    excludes={(n.text or '').strip() for n in section.findall(kind+'_exclude')}
    paths=[]
    for node in section.findall(kind+'_dir'):
        rel=(node.text or '').strip()
        directory=wazuh/rel
        if Path(rel).is_absolute() or '..' in Path(rel).parts or directory.is_symlink():raise ValueError('UNSAFE_RULESET_PATH')
        pattern=node.get('pattern')
        for path in sorted(directory.glob('*.xml')):
            if path.name in excludes or str(path.relative_to(wazuh)) in excludes:continue
            if pattern and not re.search(pattern,path.name):continue
            paths.append(path)
    for node in section.findall(kind+'_include'):
        rel=(node.text or '').strip()
        path=wazuh/rel
        if Path(rel).is_absolute() or '..' in Path(rel).parts:raise ValueError('UNSAFE_INCLUDE')
        paths.append(path)
    return list(dict.fromkeys(paths))
