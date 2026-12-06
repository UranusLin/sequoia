package pqcouncil

import (
	"strconv"
	"strings"

	"gno.land/p/nt/avl/pager/v0"
	"gno.land/p/nt/markdown/sanitize/v0"
)

// Render serves "" or "?page=N" (proposals, newest first, 20 per page) and
// "<n>" (one proposal with its council and approvals).
func Render(path string) string {
	if path != "" && path[0] != '?' {
		return renderProposal(path)
	}
	var b strings.Builder
	b.WriteString("# pqcouncil: M-of-N approval with post-quantum keys\n\n")
	b.WriteString("Each approval is a member's pqid signature over the council, the proposal number and the exact text.\n\n")
	pg := pager.NewPager(proposals, 20, true)
	pg.SizeQueryParam = ""
	page, err := pg.GetPageByPath(path)
	if err != nil {
		page = pg.GetPage(1)
	}
	b.WriteString("| # | council | approvals | text |\n|---|---|---|---|\n")
	for _, it := range page.Items {
		pr := it.Value.(*proposal)
		n := strconv.Itoa(pr.n)
		b.WriteString("| [" + n + "](" + selfPath[strings.Index(selfPath, "/"):] + ":" + n + ") | " +
			strconv.Itoa(pr.council) + " | " + state(pr) + " | " + sanitize.TableCell(pr.text) + " |\n")
	}
	b.WriteString("\n" + page.Picker(path) + "\n")
	return b.String()
}

func renderProposal(path string) string {
	p, err := strconv.Atoi(path)
	pr, ok := proposals.Get(seqKey(p)).(*proposal)
	if err != nil || !ok {
		return "# pqcouncil\n\nNo such proposal.\n"
	}
	var b strings.Builder
	b.WriteString("# Proposal " + strconv.Itoa(p) + " (council " + strconv.Itoa(pr.council) + ")\n\n")
	b.WriteString(sanitize.InlineText(pr.text) + "\n\n")
	b.WriteString("Approvals: **" + state(pr) + "**. Proposed at height " + strconv.FormatInt(pr.createdAt, 10) +
		".\n\n| member | approved with key |\n|---|---|\n")
	for _, m := range councilOf(pr).members {
		key, _ := pr.approvals.Get(m).(string)
		if key != "" {
			key = "`" + key + "`"
		}
		b.WriteString("| " + m + " | " + key + " |\n")
	}
	return b.String()
}

// state is "<approvals> of <threshold>", then "passed at height <h>" or "open".
func state(pr *proposal) string {
	s := strconv.Itoa(pr.approvals.Size()) + " of " + strconv.Itoa(councilOf(pr).threshold)
	if pr.passedAt != 0 {
		return s + ", passed at height " + strconv.FormatInt(pr.passedAt, 10)
	}
	return s + ", open"
}
