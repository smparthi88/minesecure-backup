"""Turn the Docs export into the journal manuscript format:
Times New Roman 12 pt, 1.5 line spacing, justified body, centred title/authors/
figures/captions, editable Word equations numbered on the right, tables single-
spaced and left-aligned inside cells, byline removed.
Usage: python3 build_docx.py <export.json> <out.docx>
"""
import base64, copy, json, re, subprocess, sys, zipfile, os, html, shutil
from lxml import etree

W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
M = 'http://schemas.openxmlformats.org/officeDocument/2006/math'
w = lambda t: '{%s}%s' % (W, t)
m = lambda t: '{%s}%s' % (M, t)
PPR_ORDER = ['pStyle', 'keepNext', 'keepLines', 'pageBreakBefore', 'framePr', 'widowControl', 'numPr',
             'suppressLineNumbers', 'pBdr', 'shd', 'tabs', 'suppressAutoHyphens', 'kinsoku', 'wordWrap',
             'overflowPunct', 'topLinePunct', 'autoSpaceDE', 'autoSpaceDN', 'bidi', 'adjustRightInd',
             'snapToGrid', 'spacing', 'ind', 'contextualSpacing', 'mirrorIndents', 'suppressOverlap', 'jc',
             'textDirection', 'textAlignment', 'textboxTightWrap', 'outlineLvl', 'divId', 'cnfStyle', 'rPr',
             'sectPr', 'pPrChange']
TNR = 'Times New Roman'


def text_of(p):
    return ''.join(t.text or '' for t in p.iter(w('t')))


def ppr(p):
    pp = p.find(w('pPr'))
    if pp is None:
        pp = etree.Element(w('pPr')); p.insert(0, pp)
    return pp


def set_child(pp, name, attrs):
    old = pp.find(w(name))
    if old is not None:
        pp.remove(old)
    el = etree.SubElement(pp, w(name))
    for k, v in attrs.items():
        el.set(w(k), v)
    return el


def order_ppr(tree):
    for pp in tree.iter(w('pPr')):
        kids = list(pp)
        for k in kids:
            pp.remove(k)
        kids.sort(key=lambda k: PPR_ORDER.index(etree.QName(k).localname)
                  if etree.QName(k).localname in PPR_ORDER else 99)
        for k in kids:
            pp.append(k)


def omml(tex, workdir):
    md = os.path.join(workdir, 'eq.md'); out = os.path.join(workdir, 'eq.docx')
    open(md, 'w').write('$$' + tex + '$$\n')
    subprocess.run(['pandoc', md, '-o', out], check=True)
    x = etree.fromstring(zipfile.ZipFile(out).read('word/document.xml'))
    om = next(x.iter(m('oMath')))
    # schema fixes for pandoc output
    for e in om.iter(m('dPr')):
        order = ['begChr', 'sepChr', 'endChr', 'grow', 'shp', 'ctrlPr']
        kids = list(e); [e.remove(c) for c in kids]
        kids.sort(key=lambda c: order.index(etree.QName(c).localname) if etree.QName(c).localname in order else 99)
        [e.append(c) for c in kids]
    for e in om.iter(m('mcPr')):
        c = e.find(m('count'))
        if c is not None:
            e.remove(c); e.insert(0, c)
    for e in om.iter(m('rPr')):
        if e.find(m('nor')) is not None and e.find(m('sty')) is not None:
            e.remove(e.find(m('sty')))
    return copy.deepcopy(om)


def main(src_json, out_docx):
    work = os.path.join(os.path.dirname(os.path.abspath(out_docx)), 'build')
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work)
    d = json.load(open(src_json))
    raw = os.path.join(work, 'export.docx')
    open(raw, 'wb').write(base64.b64decode(d['data']['bytes_b64']))
    x = os.path.join(work, 'x'); zipfile.ZipFile(raw).extractall(x)
    doc_path = os.path.join(x, 'word', 'document.xml'); sty_path = os.path.join(x, 'word', 'styles.xml')
    tree = etree.parse(doc_path); body = tree.getroot().find(w('body'))

    # text width for tabs (twips)
    sect = body.find(w('sectPr'))
    pg = sect.find(w('pgSz')); mar = sect.find(w('pgMar'))
    width = int(pg.get(w('w'))) - int(mar.get(w('left'))) - int(mar.get(w('right')))

    paras = list(body.iter(w('p')))
    # 1) byline
    for p in paras:
        t = text_of(p)
        if re.match(r'^[A-Z][a-z]{2} \d{1,2}, \d{4}', t) and '@' in t:
            p.getparent().remove(p)
    paras = list(body.iter(w('p')))
    # 2) title + author block centred (everything before the Abstract heading)
    for p in paras:
        if text_of(p).strip() == 'Abstract':
            break
        set_child(ppr(p), 'jc', {'val': 'center'})
    # 3) equations
    n = 0
    for p in paras:
        st = p.find(w('pPr') + '/' + w('pStyle'))
        if st is None or st.get(w('val')) != 'Code':
            continue
        tex = html.unescape(text_of(p))
        n += 1
        om = omml(tex, work)
        newp = etree.Element(w('p')); pp = etree.SubElement(newp, w('pPr'))
        tabs = etree.SubElement(pp, w('tabs'))
        for val, pos in (('center', width // 2), ('right', width)):
            t = etree.SubElement(tabs, w('tab')); t.set(w('val'), val); t.set(w('pos'), str(pos))
        set_child(pp, 'spacing', {'before': '120', 'after': '120'})
        set_child(pp, 'jc', {'val': 'left'})
        r = etree.SubElement(newp, w('r')); etree.SubElement(r, w('tab'))
        newp.append(om)
        r = etree.SubElement(newp, w('r')); etree.SubElement(r, w('tab'))
        tt = etree.SubElement(r, w('t')); tt.text = '(%d)' % n
        p.getparent().replace(p, newp)
    paras = list(body.iter(w('p')))
    # 4) figures and captions centred; table captions keep with table
    for i, p in enumerate(paras):
        t = text_of(p).strip()
        if p.find('.//' + w('drawing')) is not None:
            pp = ppr(p); set_child(pp, 'jc', {'val': 'center'}); set_child(pp, 'keepNext', {})
            set_child(pp, 'spacing', {'before': '200', 'after': '60', 'line': '240', 'lineRule': 'auto'})
        elif re.match(r'^Fig\. \d+\.', t):
            pp = ppr(p); set_child(pp, 'jc', {'val': 'center'})
            set_child(pp, 'spacing', {'before': '60', 'after': '240', 'line': '240', 'lineRule': 'auto'})
        elif re.match(r'^Table \d+\.', t) and p.getparent() is body:
            pp = ppr(p); set_child(pp, 'jc', {'val': 'center'}); set_child(pp, 'keepNext', {})
            set_child(pp, 'spacing', {'before': '240', 'after': '80'})
    # 5) tables: single spacing, left; paragraph after a table gets space
    for tbl in body.iter(w('tbl')):
        for p in tbl.iter(w('p')):
            pp = ppr(p)
            set_child(pp, 'spacing', {'before': '30', 'after': '30', 'line': '240', 'lineRule': 'auto'})
            set_child(pp, 'jc', {'val': 'left'})
        nxt = tbl.getnext()
        if nxt is not None and nxt.tag == w('p'):
            set_child(ppr(nxt), 'spacing', {'before': '240'})
    # 6) no run-level fonts/sizes in the body except what styles give
    for rpr in body.iter(w('rPr')):
        for tag in ('rFonts',):
            for e in rpr.findall(w(tag)):
                rpr.remove(e)
    order_ppr(tree)
    tree.write(doc_path, xml_declaration=True, encoding='UTF-8', standalone=True)

    st = etree.parse(sty_path); root = st.getroot()
    for rf in root.iter(w('rFonts')):
        for a in ('ascii', 'hAnsi', 'eastAsia', 'cs'):
            rf.set(w(a), TNR)
    dd = root.find(w('docDefaults'))
    rp = dd.find(w('rPrDefault') + '/' + w('rPr'))
    for tag in ('sz', 'szCs'):
        rp.find(w(tag)).set(w('val'), '24')
    pp = dd.find(w('pPrDefault') + '/' + w('pPr'))
    set_child(pp, 'spacing', {'after': '120', 'line': '360', 'lineRule': 'auto'})
    set_child(pp, 'jc', {'val': 'both'})
    sizes = {'Heading1': ('28', 'center'), 'Heading2': ('24', 'left'), 'Heading3': ('24', 'left'), 'Title': ('28', 'center')}
    for s in root.iter(w('style')):
        sid = s.get(w('styleId'))
        if sid in sizes:
            sz, jc = sizes[sid]
            r = s.find(w('rPr'))
            if r is None:
                r = etree.SubElement(s, w('rPr'))
            for tag in ('sz', 'szCs'):
                e = r.find(w(tag))
                if e is None:
                    e = etree.SubElement(r, w(tag))
                e.set(w('val'), sz)
            p2 = s.find(w('pPr'))
            if p2 is None:
                p2 = etree.Element(w('pPr')); s.insert(3, p2)
            set_child(p2, 'jc', {'val': jc})
    order_ppr(st)
    st.write(sty_path, xml_declaration=True, encoding='UTF-8', standalone=True)

    if os.path.exists(out_docx):
        os.remove(out_docx)
    with zipfile.ZipFile(out_docx, 'w', zipfile.ZIP_DEFLATED) as z:
        for rootdir, _, files in os.walk(x):
            for f in files:
                full = os.path.join(rootdir, f)
                z.write(full, os.path.relpath(full, x))
    print('equations', n, 'text width', width)


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
