"""Python stdlib `difflib` compatible sequence matching & diff utilities."""

__all__ = [
    "SequenceMatcher",
    "context_diff",
    "get_close_matches",
    "ndiff",
    "restore",
    "unified_diff",
]


class SequenceMatcher:
    def __init__(self, isjunk=None, a="", b="", autojunk=True):
        self.isjunk = isjunk
        self.autojunk = autojunk
        self.a = ""
        self.b = ""
        self._b2j = {}
        self._matching_blocks = None
        self._opcodes = None
        self.set_seqs(a, b)

    def set_seqs(self, a, b):
        self.set_seq1(a)
        self.set_seq2(b)

    def set_seq1(self, a):
        if a is self.a:
            return
        self.a = a
        self._matching_blocks = None
        self._opcodes = None

    def set_seq2(self, b):
        if b is self.b:
            return
        self.b = b
        self._matching_blocks = None
        self._opcodes = None
        b2j = {}
        for i, elt in enumerate(b):
            if self.isjunk is not None and self.isjunk(elt):
                continue
            if elt in b2j:
                b2j[elt].append(i)
            else:
                b2j[elt] = [i]
        self._b2j = b2j

    def find_longest_match(self, alo=0, ahi=None, blo=0, bhi=None):
        a = self.a
        b = self.b
        if ahi is None:
            ahi = len(a)
        if bhi is None:
            bhi = len(b)
        b2j = self._b2j
        besti = alo
        bestj = blo
        bestsize = 0
        j2len = {}
        for i in range(alo, ahi):
            newj2len = {}
            for j in b2j.get(a[i], ()):
                if j < blo:
                    continue
                if j >= bhi:
                    break
                k = j2len.get(j - 1, 0) + 1
                newj2len[j] = k
                if k > bestsize:
                    besti = i - k + 1
                    bestj = j - k + 1
                    bestsize = k
            j2len = newj2len
        while besti > alo and bestj > blo and a[besti - 1] == b[bestj - 1]:
            besti -= 1
            bestj -= 1
            bestsize += 1
        while besti + bestsize < ahi and bestj + bestsize < bhi and a[besti + bestsize] == b[bestj + bestsize]:
            bestsize += 1
        return (besti, bestj, bestsize)

    def get_matching_blocks(self):
        if self._matching_blocks is not None:
            return self._matching_blocks
        la = len(self.a)
        lb = len(self.b)
        queue = [(0, la, 0, lb)]
        matching = []
        while queue:
            alo, ahi, blo, bhi = queue.pop()
            i, j, k = self.find_longest_match(alo, ahi, blo, bhi)
            if k:
                matching.append((i, j, k))
                if alo < i and blo < j:
                    queue.append((alo, i, blo, j))
                if i + k < ahi and j + k < bhi:
                    queue.append((i + k, ahi, j + k, bhi))
        matching.sort()
        non_adjacent = []
        i1 = 0
        j1 = 0
        k1 = 0
        for i2, j2, k2 in matching:
            if i1 + k1 == i2 and j1 + k1 == j2:
                k1 += k2
            else:
                if k1:
                    non_adjacent.append((i1, j1, k1))
                i1, j1, k1 = i2, j2, k2
        if k1:
            non_adjacent.append((i1, j1, k1))
        non_adjacent.append((la, lb, 0))
        self._matching_blocks = non_adjacent
        return non_adjacent

    def get_opcodes(self):
        if self._opcodes is not None:
            return self._opcodes
        i = 0
        j = 0
        answer = []
        for ai, bj, size in self.get_matching_blocks():
            tag = ""
            if i < ai and j < bj:
                tag = "replace"
            elif i < ai:
                tag = "delete"
            elif j < bj:
                tag = "insert"
            if tag:
                answer.append((tag, i, ai, j, bj))
            i = ai + size
            j = bj + size
            if size:
                answer.append(("equal", ai, i, bj, j))
        self._opcodes = answer
        return answer

    def get_grouped_opcodes(self, n=3):
        codes = self.get_opcodes()
        if not codes:
            codes = [("equal", 0, 1, 0, 1)]
        if codes[0][0] == "equal":
            tag, i1, i2, j1, j2 = codes[0]
            codes[0] = (tag, max(i1, i2 - n), i2, max(j1, j2 - n), j2)
        if codes[-1][0] == "equal":
            tag, i1, i2, j1, j2 = codes[-1]
            codes[-1] = (tag, i1, min(i2, i1 + n), j1, min(j2, j1 + n))
        nn = n + n
        groups = []
        group = []
        for tag, i1, i2, j1, j2 in codes:
            if tag == "equal" and i2 - i1 > nn:
                group.append((tag, i1, min(i2, i1 + n), j1, min(j2, j1 + n)))
                groups.append(group)
                group = []
                i1 = max(i1, i2 - n)
                j1 = max(j1, j2 - n)
            group.append((tag, i1, i2, j1, j2))
        if group and not (len(group) == 1 and group[0][0] == "equal"):
            groups.append(group)
        return groups

    def ratio(self):
        total = len(self.a) + len(self.b)
        if total == 0:
            return 1.0
        matches = sum(triple[2] for triple in self.get_matching_blocks())
        return (2.0 * matches) / total

    def quick_ratio(self):
        return self.ratio()


def _format_range_unified(start, stop):
    beginning = start + 1
    length = stop - start
    if length == 1:
        return str(beginning)
    if not length:
        beginning -= 1
    return f"{beginning},{length}"


def unified_diff(a, b, fromfile="", tofile="", fromfiledate="", tofiledate="", n=3, lineterm="\n"):
    a_list = list(a)
    b_list = list(b)
    out = []
    started = False
    for group in SequenceMatcher(None, a_list, b_list).get_grouped_opcodes(n):
        if not started:
            started = True
            fromdate = f"\t{fromfiledate}" if fromfiledate else ""
            todate = f"\t{tofiledate}" if tofiledate else ""
            out.append(f"--- {fromfile}{fromdate}{lineterm}")
            out.append(f"+++ {tofile}{todate}{lineterm}")
        first = group[0]
        last = group[-1]
        file1_range = _format_range_unified(first[1], last[2])
        file2_range = _format_range_unified(first[3], last[4])
        out.append(f"@@ -{file1_range} +{file2_range} @@{lineterm}")
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                for line in a_list[i1:i2]:
                    out.append(" " + line)
            else:
                if tag in ("replace", "delete"):
                    for line in a_list[i1:i2]:
                        out.append("-" + line)
                if tag in ("replace", "insert"):
                    for line in b_list[j1:j2]:
                        out.append("+" + line)
    return out


def context_diff(a, b, fromfile="", tofile="", fromfiledate="", tofiledate="", n=3, lineterm="\n"):
    a_list = list(a)
    b_list = list(b)
    out = []
    started = False
    for group in SequenceMatcher(None, a_list, b_list).get_grouped_opcodes(n):
        if not started:
            started = True
            fromdate = f"\t{fromfiledate}" if fromfiledate else ""
            todate = f"\t{tofiledate}" if tofiledate else ""
            out.append(f"*** {fromfile}{fromdate}{lineterm}")
            out.append(f"--- {tofile}{todate}{lineterm}")
        first = group[0]
        last = group[-1]
        out.append("***************" + lineterm)
        out.append(f"*** {first[1] + 1},{last[2]} ****{lineterm}")
        for tag, i1, i2, _j1, _j2 in group:
            prefix = "  " if tag == "equal" else ("- " if tag == "delete" else "! ")
            if tag != "insert":
                for line in a_list[i1:i2]:
                    out.append(prefix + line)
        out.append(f"--- {first[3] + 1},{last[4]} ----{lineterm}")
        for tag, _i1, _i2, j1, j2 in group:
            prefix = "  " if tag == "equal" else ("+ " if tag == "insert" else "! ")
            if tag != "delete":
                for line in b_list[j1:j2]:
                    out.append(prefix + line)
    return out


def ndiff(a, b):
    a_list = list(a)
    b_list = list(b)
    out = []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, a_list, b_list).get_opcodes():
        if tag == "equal":
            for line in a_list[i1:i2]:
                out.append("  " + line)
        elif tag == "delete":
            for line in a_list[i1:i2]:
                out.append("- " + line)
        elif tag == "insert":
            for line in b_list[j1:j2]:
                out.append("+ " + line)
        else:
            for line in a_list[i1:i2]:
                out.append("- " + line)
            for line in b_list[j1:j2]:
                out.append("+ " + line)
    return out


def restore(delta, which):
    if which not in (1, 2):
        raise ValueError(f"unknown delta choice (must be 1 or 2): {which!r}")
    prefixes = ("  ", "- ") if which == 1 else ("  ", "+ ")
    return [line[2:] for line in delta if line[:2] in prefixes]


def get_close_matches(word, possibilities, n=3, cutoff=0.6):
    if n <= 0:
        raise ValueError(f"n must be > 0: {n!r}")
    if not 0.0 <= cutoff <= 1.0:
        raise ValueError(f"cutoff must be in [0.0, 1.0]: {cutoff!r}")
    scored = []
    s = SequenceMatcher()
    s.set_seq2(word)
    for x in possibilities:
        s.set_seq1(x)
        r = s.ratio()
        if r >= cutoff:
            scored.append((r, x))
    scored.sort(reverse=True)
    return [x for _, x in scored[:n]]
