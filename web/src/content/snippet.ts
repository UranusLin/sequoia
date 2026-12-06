// The shortest correct use of pqid, copied verbatim from README.md
// ("Use it in your realm"). snippet.test.ts fails if the two drift apart.
export const realmSnippet = `import "gno.land/r/slhgno/pqid"

func DoThing(cur realm, id string, arg string, deadline int64, sig []byte) {
	payload := "do-thing|" + arg                       // unambiguous: free text last, fixed fields first
	pqid.Authorize(cross(cur), id, deadline, payload, sig)
	// ... act for id ...
}

func DigestDoThing(id string, arg string, deadline int64) string {
	return pqid.DigestAuthorize("gno.land/r/you/realm", id, deadline, "do-thing|"+arg)
}`;

export const authorizeSignature = `func Authorize(cur realm, id string, deadline int64, payload string, sig []byte) (nonce uint64, epoch uint64, keyID string)`;
