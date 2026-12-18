package drupal

import (
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"testing"
)

// TestLabDiff compares the emulation with the lab Drupal (recordings/README.md) on random filters.
// Set DRUPAL_LAB to a seed with the lab listening on 127.0.0.1:8089.
func TestLabDiff(t *testing.T) {
	if os.Getenv("DRUPAL_LAB") == "" {
		t.Skip()
	}
	recs := loadRecordings(t)
	site := labSite(t)
	objs := labObjects(t, recs)
	r := rand.New(rand.NewSource(int64(len(os.Getenv("DRUPAL_LAB")))))
	pick := func(xs ...string) string { return xs[r.Intn(len(xs))] }
	paths := []string{"title", "status", "uid.name", "uid.meta.drupal_internal__target_id.entity.mail", "uid.meta.drupal_internal__target_id.entity.pass", "uid.meta.drupal_internal__target_id.entity.name", "field_tags.name", "field_tags.meta.drupal_internal__target_id", "field_tags.meta.drupal_internal__target_id.entity.name", "field_tags.meta.drupal_internal__target_id.entity.status", "body.value", "uid.entity.name", "field_tags.id", "drupal_internal__nid", "uid", "promote", "created", "uid.meta.drupal_internal__target_id.entity.status", "uid.meta.drupal_internal__target_id.entity.timezone", "revision_uid.meta.drupal_internal__target_id.entity.mail"}
	ops := []string{"=", "<>", "STARTS_WITH", "CONTAINS", "ENDS_WITH", ">", "<", ">=", "IN", "NOT IN", "BETWEEN", "IS NULL", "IS NOT NULL", "starts_with"}
	vals := []string{"t", "T.ADEYEMI@BRINDLEWOODPAY.EXAMPLE", "$2y$10$8", "$2Y$10$8", "1", "0", "2", "acq", "Acquisition-2027", "a", "Europe/London", "admin", "k.haddad", "1741683737", "Open", "%", "_"}
	n, bad := 0, 0
	for i := 0; i < 400; i++ {
		q := url.Values{}
		groups := 1 + r.Intn(3)
		for g := 0; g < groups; g++ {
			k := "f" + string(rune('a'+g))
			op := pick(ops...)
			q.Set("filter["+k+"][condition][path]", pick(paths...))
			q.Set("filter["+k+"][condition][operator]", op)
			switch op {
			case "IN", "NOT IN", "BETWEEN":
				q.Add("filter["+k+"][condition][value][]", pick(vals...))
				q.Add("filter["+k+"][condition][value][]", pick(vals...))
			case "IS NULL", "IS NOT NULL":
			default:
				q.Set("filter["+k+"][condition][value]", pick(vals...))
			}
			if r.Intn(3) == 0 {
				q.Set("filter["+k+"][condition][memberOf]", "grp")
				q.Set("filter[grp][group][conjunction]", pick("OR", "AND"))
			}
		}
		if r.Intn(3) == 0 {
			q.Set("sort", pick("title", "-uid.meta.drupal_internal__target_id.entity.pass", "created,-title", "uid.name"))
		}
		if r.Intn(4) == 0 {
			q.Set("page[limit]", pick("1", "2", "abc"))
		}
		if r.Intn(4) == 0 {
			q.Set("include", pick("uid", "field_tags", "uid,field_tags"))
		}
		target := pick("/jsonapi/node/article", "/jsonapi/node/article", "/jsonapi/user/user", "/jsonapi/taxonomy_term/tags") + "?" + q.Encode()
		req, _ := http.NewRequest("GET", "http://127.0.0.1:8089"+target, nil)
		req.Host = "newsroom.brindlewoodpay.example"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		res := Eval(Request{Method: "GET", Target: target, Site: site})
		got := objs.Respond(res, 0, labBase, labBase, "GET", target, nil, nil)
		n++
		if got.Status != resp.StatusCode || normal(got.Body) != normal(string(body)) {
			bad++
			a, b := normal(got.Body), normal(string(body))
			j := 0
			for j < len(a) && j < len(b) && a[j] == b[j] {
				j++
			}
			if bad < 15 {
				t.Errorf("%s\n%d vs lab %d at %d\n got %.250s\nwant %.250s", target, got.Status, resp.StatusCode, j, a[max(0, j-60):], b[max(0, j-60):])
			}
		}
	}
	t.Logf("%d/%d differ", bad, n)
}
