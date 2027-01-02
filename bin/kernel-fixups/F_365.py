"""F-365: give transit tunnels a hardware key (W3-6, fdo.transit_offload).

ESP, GRE, IPIP and 6in4 that the router only forwards have no ports, so the
flowtable names them by address pair and protocol. The hard parser walks on into
the tunnel, and the 50-byte routed key would then hold inner fields.

With FMAN_PCD_PUNT_TRANSIT the port's own IPv4 program (F-364) ends the parse at
the outer header for protocols 4, 41 and 47; FMAN_PCD_PUNT_TRANSIT_ESP does the
same for protocol 50 over IPv4 and IPv6. $nia stays untouched, so the frame goes
on to KeyGen with the outer addresses, the protocol and zero ports: one more kind
of record in the same table, with no second lookup. The punt tests come first, so
TTL, IPv4 options and hop-by-hop still reach the kernel.

ESP has its own bit because a port that terminates IPsec needs the ESP HXS for
its SPI class. Both bits need FMAN_PCD_PUNT_TTL. fman_pcd_ctl_punt_get() tells
which bits are really in effect, since a full parser arena falls back to the
shared code.

Must run after F-364. Idempotent; count-gated anchors.
"""

import sys
from pathlib import Path

MARK = "F-365"
FILE = Path("drivers/net/ethernet/freescale/fman/fman_pcd.c")
HDR = Path("include/linux/fsl/fman_pcd.h")

HDR_EDITS = (
    ("#define FMAN_PCD_PUNT_ALL\t(FMAN_PCD_PUNT_TCP_CTL | FMAN_PCD_PUNT_TTL)\n",
     "/* F-365: not punts. End the parse of a transit tunnel at its outer header, so\n"
     " * that the routed key is address pair + protocol. Both need _PUNT_TTL. */\n"
     "#define FMAN_PCD_PUNT_TRANSIT\t0x4\t/* IPv4 protocols 4, 41, 47 */\n"
     "#define FMAN_PCD_PUNT_TRANSIT_ESP 0x8\t/* ESP over IPv4 and IPv6 */\n"
     "#define FMAN_PCD_PUNT_ALL\t(FMAN_PCD_PUNT_TCP_CTL | FMAN_PCD_PUNT_TTL | \\\n"
     "\t\t\t\t FMAN_PCD_PUNT_TRANSIT | FMAN_PCD_PUNT_TRANSIT_ESP)\n"),
    ("int fman_pcd_ctl_punt_set(struct fman *fm, u8 hw_port_id, u32 mask);\n",
     "int fman_pcd_ctl_punt_set(struct fman *fm, u8 hw_port_id, u32 mask);\n"
     "u32 fman_pcd_ctl_punt_get(struct fman *fm, u8 hw_port_id);\n"),
)

EDITS = (
    ("#define FMAN_PCD_PUNT_IP_WORDS\t\t12U\t/* F-364 */\n",
     "#define FMAN_PCD_PUNT_IP_WORDS\t\t20U\t/* F-364: most an IP program needs */\n"
     "#define FMAN_PCD_PUNT_TRANSIT_ANY\t\\\n"
     "\t(FMAN_PCD_PUNT_TRANSIT | FMAN_PCD_PUNT_TRANSIT_ESP)\n"),
    ("\tu8 copy_words[FMAN_PCD_PUNT_NHXS];\n",
     "\tu8 copy_words[FMAN_PCD_PUNT_NHXS];\n"
     "\tu8 want[FMAN_PCD_PUNT_NHXS];\t/* F-365: transit bits asked for */\n"
     "\tu8 transit[FMAN_PCD_PUNT_NHXS];\t/* ... and in the attached program */\n"),
    # builder: optional protocol tests between the punt tests and the jump
    (" * the return (+21). A punt confirms its header before it ends the parse, so\n",
     " * the return (+21). F-365 puts the tests of @transit's protocols before that\n"
     " * jump, which moves both targets; they jump to the end of parse behind the\n"
     " * $nia stores. A punt confirms its header before it ends the parse, so\n"),
    ("static int fman_pcd_punt_build_ip(u16 prs_off, u16 label, u32 nia,\n"
     "\t\t\t\t  u32 code[FMAN_PCD_PUNT_IP_WORDS])\n"
     "{\n"
     "\tconst unsigned int base = prs_off / 2U;\n"
     "\tu16 hw[FMAN_PCD_PUNT_IP_WORDS * 2];\n"
     "\tunsigned int i, from;\n"
     "\n"
     "\tif (!code || prs_off < 0x100U || (prs_off & 3U) ||\n"
     "\t    prs_off + FMAN_PCD_PUNT_IP_WORDS * 4U > 0x800U ||\n"
     "\t    (label != 0x033U && label != 0x04bU) || nia >> 24)\n"
     "\t\treturn -EINVAL;\n"
     "\tfor (i = 0; i < 13U; i++) {\n",
     "static int fman_pcd_punt_build_ip(u16 prs_off, u16 label, u32 nia, u32 transit,\n"
     "\t\t\t\t  u32 code[FMAN_PCD_PUNT_IP_WORDS])\n"
     "{\n"
     "\tconst unsigned int base = prs_off / 2U;\n"
     "\tconst bool v6 = label == 0x04bU;\n"
     "\tconst u16 *proto = v6 ? fman_pcd_punt_transit_v6 : fman_pcd_punt_transit_v4;\n"
     "\tconst unsigned int words = fman_pcd_punt_ip_words(label, transit);\n"
     "\tu16 hw[FMAN_PCD_PUNT_IP_WORDS * 2] = {};\n"
     "\tunsigned int i, from, n, punt, end;\n"
     "\n"
     "\tif (!code || prs_off < 0x100U || (prs_off & 3U) ||\n"
     "\t    prs_off + words * 4U > 0x800U ||\n"
     "\t    (label != 0x033U && label != 0x04bU) || nia >> 24)\n"
     "\t\treturn -EINVAL;\n"
     "\t/* n = the jump to the return, punt = the $nia stores */\n"
     "\tn = 12U;\n"
     "\tfor (i = 0; proto[i]; i++)\n"
     "\t\tif (fman_pcd_punt_transit_bit(proto[i]) & transit)\n"
     "\t\t\tn += n == 12U ? 5U : 4U;\n"
     "\tpunt = n + 1U;\n"
     "\tend = punt + 6U;\n"
     "\tfor (i = 0; i < 12U; i++) {\n"),
    ("\tfor (i = 2; i <= 10U; i += 4)\n"
     "\t\thw[i] = (u16)((hw[i] & ~0x3ffU) | (base + 13U));\n"
     "\thw[12] = (u16)((hw[12] & ~0x3ffU) | (base + 21U));\n"
     "\thw[13] = 0x095f;\t\t/* $nia */\n"
     "\thw[14] = (u16)nia;\n"
     "\thw[15] = (u16)(nia >> 16);\n"
     "\thw[16] = 0x094f;\t\t/* $hpnia */\n"
     "\thw[17] = (u16)nia;\n"
     "\thw[18] = (u16)(nia >> 16);\n"
     "\thw[19] = 0x0001;\t\t/* confirm */\n"
     "\thw[20] = 0x1bff;\t\t/* end of parse */\n"
     "\thw[21] = 0x0001;\n"
     "\thw[22] = 0x1bfe;\t\t/* back to the hard parser */\n"
     "\thw[23] = 0;\n"
     "\tfor (i = 0; i < FMAN_PCD_PUNT_IP_WORDS; i++)\n"
     "\t\tcode[i] = ((u32)hw[2 * i] << 16) | hw[2 * i + 1];\n"
     "\treturn 0;\n",
     "\tfor (i = 2; i <= 10U; i += 4)\n"
     "\t\thw[i] = (u16)((hw[i] & ~0x3ffU) | (base + punt));\n"
     "\tfrom = 12U;\n"
     "\tfor (i = 0; proto[i]; i++) {\n"
     "\t\tif (!(fman_pcd_punt_transit_bit(proto[i]) & transit))\n"
     "\t\t\tcontinue;\n"
     "\t\thw[from++] = 0;\n"
     "\t\t/* load the protocol (IPv4 byte 9) or next header (IPv6 byte 6) */\n"
     "\t\thw[from++] = v6 ? 0x9b8e : 0xa78e;\n"
     "\t\thw[from++] = (u16)(0x4000U | (base + end));\t/* jump if equal */\n"
     "\t\thw[from++] = proto[i];\n"
     "\t}\n"
     "\tif (from != 12U)\n"
     "\t\thw[from++] = 0;\n"
     "\thw[n] = (u16)(0x1800U | (base + end + 2U));\n"
     "\thw[punt] = 0x095f;\t\t/* $nia */\n"
     "\thw[punt + 1U] = (u16)nia;\n"
     "\thw[punt + 2U] = (u16)(nia >> 16);\n"
     "\thw[punt + 3U] = 0x094f;\t\t/* $hpnia */\n"
     "\thw[punt + 4U] = (u16)nia;\n"
     "\thw[punt + 5U] = (u16)(nia >> 16);\n"
     "\thw[end] = 0x0001;\t\t/* confirm */\n"
     "\thw[end + 1U] = 0x1bff;\t\t/* end of parse */\n"
     "\thw[end + 2U] = 0x0001;\n"
     "\thw[end + 3U] = 0x1bfe;\t\t/* back to the hard parser */\n"
     "\tfor (i = 0; i < words; i++)\n"
     "\t\tcode[i] = ((u32)hw[2 * i] << 16) | hw[2 * i + 1];\n"
     "\treturn 0;\n"),
    ("/*\n * F-364: relocate the shared IPv4 or IPv6 routine at @label",
     "/* F-365: protocols whose parse ends at the outer header; 0 ends the list. */\n"
     "static const u16 fman_pcd_punt_transit_v4[] = { 4, 41, 47, 50, 0 };\n"
     "static const u16 fman_pcd_punt_transit_v6[] = { 50, 0 };\n"
     "\n"
     "static u32 fman_pcd_punt_transit_bit(u16 proto)\n"
     "{\n"
     "\treturn proto == 50 ? FMAN_PCD_PUNT_TRANSIT_ESP : FMAN_PCD_PUNT_TRANSIT;\n"
     "}\n"
     "\n"
     "/* The part of @mask that changes the program of the HXS at @label. */\n"
     "static u8 fman_pcd_punt_transit_want(u16 label, u32 mask)\n"
     "{\n"
     "\tif (label == 0x033U)\n"
     "\t\treturn (u8)(mask & FMAN_PCD_PUNT_TRANSIT_ANY);\n"
     "\treturn label == 0x04bU ? (u8)(mask & FMAN_PCD_PUNT_TRANSIT_ESP) : 0;\n"
     "}\n"
     "\n"
     "/* 12 words without protocol tests; each test is 4 halfwords, plus one. */\n"
     "static unsigned int fman_pcd_punt_ip_words(u16 label, u32 transit)\n"
     "{\n"
     "\tunsigned int tests;\n"
     "\n"
     "\ttransit = fman_pcd_punt_transit_want(label, transit);\n"
     "\ttests = ((transit & FMAN_PCD_PUNT_TRANSIT) ? 3U : 0U) +\n"
     "\t\t((transit & FMAN_PCD_PUNT_TRANSIT_ESP) ? 1U : 0U);\n"
     "\treturn tests ? 12U + 2U * tests : 12U;\n"
     "}\n"
     "\n"
     "/*\n * F-364: relocate the shared IPv4 or IPv6 routine at @label"),
    # attach: a transit program needs its own copy even without a policer
    ("\tconst unsigned int words = tcp ? FMAN_PCD_PUNT_TCP_RSS_WORDS :\n"
     "\t\t\t\t\t FMAN_PCD_PUNT_IP_WORDS;\n"
     "\tu32 label = fman_pcd_punt_hxs[i].label;\n"
     "\tu32 nia = fman_pcd_punt_nia_locked(fman_get_pcd(fm), hw_port_id, i);\n",
     "\tu32 label = fman_pcd_punt_hxs[i].label;\n"
     "\tu8 transit = slot->want[i];\n"
     "\tconst unsigned int words = tcp ? FMAN_PCD_PUNT_TCP_RSS_WORDS :\n"
     "\t\t\t\t\t fman_pcd_punt_ip_words((u16)label, transit);\n"
     "\tu32 nia = fman_pcd_punt_nia_locked(fman_get_pcd(fm), hw_port_id, i);\n"),
    ("\tint rc = 0;\n\n\tif (nia)\n\t\trc = fman_pcd_g4_prs_alloc_locked(",
     "\tint rc = 0;\n\n"
     "\tif (!nia && transit)\n"
     "\t\tnia = 0x00500002U;\t/* punts go where the shared code sends them */\n"
     "\tif (nia)\n\t\trc = fman_pcd_g4_prs_alloc_locked("),
    ("\t\toff = 0;\n\t} else if (rc) {\n\t\treturn rc;\n\t}\n",
     "\t\toff = 0;\n\t\ttransit = 0;\n\t} else if (rc) {\n\t\treturn rc;\n\t}\n"),
    ("fman_pcd_punt_build_ip(off, (u16)label, nia, code);\n",
     "fman_pcd_punt_build_ip(off, (u16)label, nia, transit, code);\n"),
    ("\tslot->copy_words[i] = (u8)words;\n",
     "\tslot->copy_words[i] = (u8)words;\n\tslot->transit[i] = transit;\n"),
    ("\tslot->copy_off[i] = 0;\n\tif (!off)\n\t\treturn 0;\n",
     "\tslot->copy_off[i] = 0;\n\tslot->transit[i] = 0;\n\tif (!off)\n\t\treturn 0;\n"),
    # set: a changed program is detached and attached again
    ("\tif (!fm || !fm->hwp_regs || (mask & ~FMAN_PCD_PUNT_ALL))\n\t\treturn -EINVAL;\n",
     "\tif (!fm || !fm->hwp_regs || (mask & ~FMAN_PCD_PUNT_ALL) ||\n"
     "\t    ((mask & FMAN_PCD_PUNT_TRANSIT_ANY) && !(mask & FMAN_PCD_PUNT_TTL)))\n"
     "\t\treturn -EINVAL;\n"),
    ("\t\tint rc;\n\n\t\tif (want == have)\n\t\t\tcontinue;\n\t\trc = want ?",
     "\t\tu8 transit = fman_pcd_punt_transit_want(fman_pcd_punt_hxs[i].label,\n"
     "\t\t\t\t\t\t\tmask);\n"
     "\t\tint rc;\n\n"
     "\t\tif (want == have && (!want || transit == slot->want[i]))\n"
     "\t\t\tcontinue;\n"
     "\t\tif (want && have) {\n"
     "\t\t\trc = fman_pcd_punt_detach_locked(fm, slot, port, i);\n"
     "\t\t\tif (rc && !ret)\n"
     "\t\t\t\tret = rc;\n"
     "\t\t\tif (slot->attached & BIT(i))\n"
     "\t\t\t\tcontinue;\n"
     "\t\t}\n"
     "\t\tslot->want[i] = transit;\n"
     "\t\trc = want ?"),
    ("EXPORT_SYMBOL_GPL(fman_pcd_ctl_punt_set);\n",
     "EXPORT_SYMBOL_GPL(fman_pcd_ctl_punt_set);\n"
     "\n"
     "/**\n"
     " * fman_pcd_ctl_punt_get() - what fman_pcd_ctl_punt_set() left in effect (F-365)\n"
     " * @fm: FMan instance\n"
     " * @hw_port_id: BMI hardware port id of an RX port\n"
     " *\n"
     " * Return: FMAN_PCD_PUNT_* bits of the attached programs. A transit bit is set\n"
     " * only when every HXS that needs it has it.\n"
     " */\n"
     "u32 fman_pcd_ctl_punt_get(struct fman *fm, u8 hw_port_id)\n"
     "{\n"
     "\tu32 mask = 0, missing = 0;\n"
     "\tunsigned int i, j;\n"
     "\n"
     "\tmutex_lock(&fman_pcd_punt_lock);\n"
     "\tfor (i = 0; fman_pcd_punt_fm == fm && i < ARRAY_SIZE(fman_pcd_punt_ports); i++) {\n"
     "\t\tstruct fman_pcd_punt_port *pp = &fman_pcd_punt_ports[i];\n"
     "\n"
     "\t\tif (!pp->port || pp->hw_port_id != hw_port_id)\n"
     "\t\t\tcontinue;\n"
     "\t\tfor (j = 0; j < FMAN_PCD_PUNT_NHXS; j++) {\n"
     "\t\t\tu8 need = fman_pcd_punt_transit_want(fman_pcd_punt_hxs[j].label,\n"
     "\t\t\t\t\t\t\t     FMAN_PCD_PUNT_ALL);\n"
     "\n"
     "\t\t\tif (!(pp->attached & BIT(j))) {\n"
     "\t\t\t\tmissing |= need;\n"
     "\t\t\t\tcontinue;\n"
     "\t\t\t}\n"
     "\t\t\tmask |= fman_pcd_punt_hxs[j].feature | pp->transit[j];\n"
     "\t\t\tmissing |= need & ~pp->transit[j];\n"
     "\t\t}\n"
     "\t}\n"
     "\tmutex_unlock(&fman_pcd_punt_lock);\n"
     "\treturn mask & ~missing;\n"
     "}\n"
     "EXPORT_SYMBOL_GPL(fman_pcd_ctl_punt_get);\n"),
)


def apply(root: Path) -> None:
    out = {}
    for rel, edits in ((FILE, EDITS), (HDR, HDR_EDITS)):
        path = root / rel
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            sys.exit(f"### {MARK}: FATAL: {path} not found")
        if MARK in text:
            print(f"### {MARK}: {rel.name} already applied")
            continue
        for old, new in edits:
            if text.count(old) != 1:
                sys.exit(f"### {MARK}: FATAL: {rel.name}: {old[:70]!r} found {text.count(old)} times (expected 1)")
            text = text.replace(old, new)
        out[path] = text
    for path, text in out.items():
        path.write_text(text, encoding="utf-8")
        print(f"### {MARK}: patched {path}")


if __name__ == "__main__":
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
