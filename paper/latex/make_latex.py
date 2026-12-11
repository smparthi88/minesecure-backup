"""Convert pandoc's raw.tex (from the manuscript docx) into an elsarticle manuscript."""
import re
import sys

src = open(sys.argv[1], encoding="utf-8").read()
out_path = sys.argv[2]

# ---------------------------------------------------------------- clean pandoc noise
src = re.sub(r"\\hypertarget\{[^}]*\}\{%\n", "", src)
src = re.sub(r"(\\(?:sub)*section\{[^\n]*\})\\label\{[^}]*\}\}", r"\1", src)
src = src.replace("\\textquotesingle ", "'").replace("\\textquotesingle{}", "'").replace("\\textquotesingle", "'")


def between(a, b):
    i = src.index(a); j = src.index(b, i)
    return src[i + len(a):j]


title = re.search(r"\\section\{([^}]*)\}", src).group(1)
abstract = between("\\subsection{Abstract}", "\\textbf{Keywords:}").strip()
keywords = re.search(r"\\textbf\{Keywords:\}([^\n]*)", src).group(1).strip().rstrip(".")
body = between("\\subsection{1 Introduction}", "\\subsection{Declarations}")
body = "\\subsection{1 Introduction}" + body
decl = between("\\subsection{Declarations}", "\\subsection{References}")
refs = src[src.index("\\subsection{References}"):]


# ---------------------------------------------------------------- headings with labels
def head(m):
    level, num, name = m.group(1), m.group(2), m.group(3)
    cmd = "section" if level == "sub" else "subsection"
    return f"\\{cmd}{{{name}}}\\label{{sec:{num}}}"


body = re.sub(r"\\(sub|subsub)section\{(\d+(?:\.\d+)?) ([^}]*)\}", head, body)

# cross-references to sections
body = re.sub(r"Sections (\d+(?:\.\d+)?)--(\d+(?:\.\d+)?)",
              r"Sections~\\ref{sec:\1}--\\ref{sec:\2}", body)
body = re.sub(r"Section (\d+(?:\.\d+)?)(?![\d])", r"Section~\\ref{sec:\1}", body)
body = re.sub(r"Sections (\d+(?:\.\d+)?) and (\d+(?:\.\d+)?)",
              r"Sections~\\ref{sec:\1} and~\\ref{sec:\2}", body)


# ---------------------------------------------------------------- tables: caption inside longtable
def table(m):
    n, cap, spec, rest = m.group(1), m.group(2).strip(), m.group(3), m.group(4)
    cap = re.sub(r"^\\textbf\{|\}$", "", cap)
    spec = spec.replace("\\begin{longtable}[]", "")
    rest = re.sub(r"\\endfirsthead.*?\\endhead\n", "", rest, flags=re.S)
    rest = rest.replace("\\endhead\n", "").replace("\\bottomrule\\noalign{}\n\\endlastfoot\n", "")
    rest = rest.replace("\\noalign{}", "")
    return ("\\begin{table}[!htbp]\n\\centering\n" f"\\caption{{{cap}}}\\label{{tab:{n}}}\n"
            "\\small\n\\begin{tabular}" + spec + "\n" + rest.rstrip() + "\n\\bottomrule\n\\end{tabular}\n\\end{table}")


body = re.sub(r"\\textbf\{Table (\d+)\.\}\s*([^\n]*)\n\n(\\begin\{longtable\}\[\]\{@\{\}.*?@\{\}\})\n(.*?)\\end\{longtable\}",
              table, body, flags=re.S)
body = re.sub(r"\bTable (\d+)\b(?!\})", r"Table~\\ref{tab:\1}", body)


# ---------------------------------------------------------------- figures
def fig(m):
    img, n, cap = m.group(1), m.group(2), m.group(3).strip()
    img = "figures/fig" + re.search(r"image(\d+)", img).group(1) + ".png"
    return ("\\begin{figure}[!htbp]\n\\centering\n"
            f"\\includegraphics[width=\\textwidth]{{{img}}}\n"
            f"\\caption{{{cap}}}\\label{{fig:{n}}}\n\\end{{figure}}")


body = re.sub(r"\\includegraphics\[[^\]]*\]\{([^}]*)\}\s*\n\nFig\. (\d+)\.\s*([^\n]*)", fig, body)
body = re.sub(r"\b(?:Figure|Fig\.) (\d+)\b", r"Fig.~\\ref{fig:\1}", body)

# ---------------------------------------------------------------- equations
EQ1 = r"""\begin{equation}
\begin{aligned}
x &= H(h)\, r^{e} \bmod N,\\
s &= \bigl(x^{d} \bmod N\bigr)\, r^{-1} \bmod N = H(h)^{d} \bmod N,\\
K_c &= \mathrm{SHA256}(s).
\end{aligned}
\label{eq:oprf}
\end{equation}"""
EQ2 = r"""\begin{equation}
r(f) =
\begin{cases}
v_{i-1}, & i = \min\{\, j : (f, v_j) \in F \,\},\\
v_n, & \text{if no } (f, v_j) \in F.
\end{cases}
\label{eq:restore}
\end{equation}"""
body = re.sub(r"\\\(x = H\(h\).*?\\\) \(1\)", lambda m: EQ1, body, flags=re.S)
body = re.sub(r"\\\(r\(f\) = .*?\\\) \(2\)", lambda m: EQ2, body, flags=re.S)
body = re.sub(r"Eq(?:uation|\.)\s*\((\d)\)", lambda m: "Eq.~(\\ref{eq:%s})" % ("oprf" if m.group(1) == "1" else "restore"), body)

# ---------------------------------------------------------------- inline notation
body = body.replace("V\\_f = (v\\_1, \\ldots, v\\_n)", "$V_f = (v_1, \\ldots, v_n)$")
body = re.sub(r"\bK\\_c\b", "$K_c$", body)
body = re.sub(r"\b((?:ent|hi|chi|b64|d)\\_(?:new|ent|hi|chi|max)(?:\\_new)?|header\\_changed|ent\\_max\\_new)\b",
              r"\\texttt{\1}", body)


# ---------------------------------------------------------------- citations
def expand(tok):
    out = []
    for part in tok.split(","):
        part = part.strip()
        if "--" in part:
            a, b = part.split("--"); out += list(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.append(int(part))
        else:
            return None
    return out


def cite(m):
    nums = expand(m.group(1))
    return m.group(0) if nums is None else "\\cite{" + ",".join(f"r{n}" for n in nums) + "}"


body = re.sub(r"\{\[\}([0-9,\s\-]+)\{\]\}", cite, body)
decl = re.sub(r"\{\[\}([0-9,\s\-]+)\{\]\}", cite, decl)

# ---------------------------------------------------------------- declarations as unnumbered sections
decl_items = re.findall(r"\\textbf\{([^}]*?)\.?\}\s*(.*?)(?=\n\n\\textbf\{|\Z)", decl.strip(), flags=re.S)
decl_tex = "\n\n".join(f"\\section*{{{h.rstrip('.')}}}\n{t.strip()}" for h, t in decl_items)
decl_tex = decl_tex.replace("github.com/smparthi88/minesecure-backup",
                            "\\url{https://github.com/smparthi88/minesecure-backup}")

# ---------------------------------------------------------------- bibliography
items = re.findall(r"\\item\s*\n\s*(.*?)(?=\n\\item|\n\\end\{enumerate\})", refs, flags=re.S)
bib = []
for i, it in enumerate(items, 1):
    it = " ".join(it.split())
    it = re.sub(r"\\href\{([^}]*)\}\{link\}", r"\\url{\1}", it)
    it = re.sub(r"\\href\{([^}]*)\}\{[^}]*\}", r"\\url{\1}", it)
    bib.append(f"\\bibitem{{r{i}}} {it}")
bib_tex = "\\begin{thebibliography}{%d}\n%s\n\\end{thebibliography}" % (len(bib), "\n\n".join(bib))

HIGHLIGHTS = [
    "Content-defined chunks save 7.39$\\times$ storage while the server never sees plaintext",
    "Server-side change miner flags ransomware edits at F1 0.9996 and 0.12\\% FPR",
    "Detects 99.0\\% of files encrypted by seven real ransomware strains",
    "Per-file restore loses 0.09\\% of legitimate edits; snapshot rollback loses 36.3\\%",
    "Need-based trigger needs 20\\%--97\\% fewer backups; code and agent are released",
]

kw = " \\sep ".join(k.strip() for k in keywords.split(";"))

PRE = r"""%% Manuscript for submission to Computers & Security (Elsevier)
%% Compile: pdflatex main && pdflatex main
\documentclass[preprint,12pt,a4paper]{elsarticle}

\usepackage[T1]{fontenc}
\usepackage[utf8]{inputenc}
\usepackage{mathptmx}          % Times New Roman text and maths
\usepackage{amsmath,amssymb}
\usepackage{graphicx}
\usepackage{booktabs,longtable,array,calc}
\usepackage{setspace}
\usepackage{newunicodechar}
\usepackage{lineno}
\usepackage[hidelinks]{hyperref}
\usepackage{xurl}
\onehalfspacing
\linenumbers                   % line numbers for review; remove for the final version
\newunicodechar{×}{\ensuremath{\times}}
\newunicodechar{−}{\ensuremath{-}}
\newunicodechar{θ}{\ensuremath{\theta}}
\newunicodechar{τ}{\ensuremath{\tau}}
\newunicodechar{∈}{\ensuremath{\in}}
\newunicodechar{≤}{\ensuremath{\leq}}
\newunicodechar{≥}{\ensuremath{\geq}}
\newunicodechar{χ}{\ensuremath{\chi}}
\newunicodechar{²}{\ensuremath{^{2}}}
\newunicodechar{¹}{\ensuremath{^{1}}}
\providecommand{\tightlist}{\setlength{\itemsep}{0pt}\setlength{\parskip}{0pt}}
\providecommand{\real}[1]{#1}

\biboptions{numbers,sort&compress}
\journal{Computers \& Security}

\begin{document}

\begin{frontmatter}

\title{%TITLE%}

\author[jj]{S. Parthiban\corref{cor1}}
\ead{smparthi88@gmail.com}
\author[srit]{Jim Mathew Philip}
\ead{jimphilip220@gmail.com}
\cortext[cor1]{Corresponding author.}

\affiliation[jj]{organization={Department of Computer Science and Engineering, JJ College of Engineering and Technology},
            city={Tiruchirappalli},
            postcode={621 215},
            state={Tamil Nadu},
            country={India}}
\affiliation[srit]{organization={Department of Computer Science and Engineering, Sri Ramakrishna Institute of Technology},
            city={Coimbatore},
            postcode={641 010},
            state={Tamil Nadu},
            country={India}}

\begin{abstract}
%ABSTRACT%
\end{abstract}

\begin{highlights}
%HIGHLIGHTS%
\end{highlights}

\begin{keyword}
%KEYWORDS%
\end{keyword}

\end{frontmatter}

"""

doc = (PRE.replace("%TITLE%", title).replace("%ABSTRACT%", abstract)
       .replace("%HIGHLIGHTS%", "\n".join("\\item " + h for h in HIGHLIGHTS))
       .replace("%KEYWORDS%", kw)
       + body.strip() + "\n\n" + decl_tex + "\n\n" + bib_tex + "\n\n\\end{document}\n")
open(out_path, "w", encoding="utf-8").write(doc)
print("sections", len(re.findall(r"\\section\{", doc)), "tables", doc.count("\\begin{longtable}"),
      "figures", doc.count("\\begin{figure}"), "equations", doc.count("\\begin{equation}"),
      "cites", doc.count("\\cite{"), "bibitems", len(bib), "leftover [n]", len(re.findall(r"\{\[\}", doc)))
