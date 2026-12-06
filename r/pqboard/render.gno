package pqboard

import (
	"strconv"
	"strings"

	"gno.land/p/nt/avl/pager/v0"
	"gno.land/p/nt/markdown/sanitize/v0"
	"gno.land/r/slhgno/pqid"
)

const pageSize = 20

// Render serves the posts, newest first, 20 per page ("?page=N").
func Render(path string) string {
	var b strings.Builder
	b.WriteString("# pqboard: posts signed with post-quantum keys\n\n")
	b.WriteString("Authors need no account: each post is signed by a [pqid](" + gnoweb(pqid.RealmPath()) + ") ")
	b.WriteString("identity and submitted by anyone. One post per identity every " + strconv.Itoa(Cooldown))
	b.WriteString(" blocks, at most " + strconv.Itoa(MaxText) + " bytes. Text is shown as plain text.\n\n")

	p := pager.NewPager(posts, pageSize, true)
	p.SizeQueryParam = ""
	page, err := p.GetPageByPath(path)
	if err != nil {
		page = p.GetPage(1)
	}
	if len(page.Items) == 0 {
		b.WriteString("No posts here.\n")
		return b.String()
	}
	b.WriteString("| height | author | key ID | text |\n|---|---|---|---|\n")
	for _, it := range page.Items {
		p := it.Value.(*post)
		b.WriteString("| " + strconv.FormatInt(p.height, 10) + " | [" + pqid.ShortID(p.id) + "](" + gnoweb(pqid.RealmPath()) + ":" +
			p.id + ") | `" + p.key + "` | " + sanitize.TableCell(p.text) + " |\n")
	}
	b.WriteString("\n" + page.Picker(path) + "\n")
	return b.String()
}

func gnoweb(pkgPath string) string { return pkgPath[strings.Index(pkgPath, "/"):] }
