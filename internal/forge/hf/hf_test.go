package hf

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/forge"
	"github.com/panterasbook29/secretMuncher/internal/forge/forgetest"
)

var ctx = context.Background()

func setup(t *testing.T, token string) (*forgetest.Server, *Client) {
	t.Helper()
	srv := forgetest.New(t).Rewrite("https://huggingface.co")
	c, err := New(forgetest.Fetch(), srv.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

func jsonRoute(body string) forgetest.Route {
	return forgetest.Route{Header: forgetest.JSON(), Body: []byte(body)}
}

func status(code int, body string, kv ...string) forgetest.Route {
	return forgetest.Route{Status: code, Header: forgetest.JSON(kv...), Body: []byte(body)}
}

func next(u string) http.Header {
	return forgetest.JSON("Link", "<"+u+`>; rel="next"`)
}

func TestOrgAndUser(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/organizations/huggingface/overview", forgetest.Replay(t, "hf_org_overview.json", ""))
	srv.Handle("/api/organizations/nope/overview", status(404, `{"error":"Sorry, we can't find the page you are looking for."}`))
	srv.Handle("/api/organizations/huggingface/socials", forgetest.Replay(t, "hf_org_socials.json", ""))
	srv.Handle("/api/users/julien-c/overview", forgetest.Replay(t, "hf_user_overview.json", ""))
	srv.Handle("/api/users/huggingface/overview", status(404, `{"error":"This user does not exist"}`))
	srv.Handle("/api/users/julien-c/socials", forgetest.Replay(t, "hf_user_socials.json", ""))
	o, err := c.OrgOverview(ctx, "huggingface")
	if err != nil || o.Name != "huggingface" || o.Fullname != "Hugging Face" || !o.IsVerified || o.NumUsers != 188 || o.NumModels != 19 || o.NumSpaces != 51 || o.NumDatasets != 44 || o.ID == "" || o.Details == "" {
		t.Fatalf("org = %+v %v", o, err)
	}
	if _, err := c.OrgOverview(ctx, "nope"); !errors.Is(err, forge.ErrNotFound) {
		t.Errorf("missing org: %v", err)
	}
	s, err := c.OrgSocials(ctx, "huggingface")
	if err != nil || s.Owner != "huggingface" || s.Handles["github"] != "huggingface" || s.Handles["twitter"] != "huggingface" {
		t.Errorf("org socials = %+v %v", s, err)
	}
	u, err := c.UserOverview(ctx, "julien-c")
	if err != nil || u.User != "julien-c" || u.Fullname != "Julien Chaumond" || u.Type != "user" || len(u.Orgs) != 3 || u.Orgs[1].Name != "huggingface" || u.NumModels != 53 || u.CreatedAt == "" || u.Details == "" {
		t.Fatalf("user = %+v %v", u, err)
	}
	// An org name on the users endpoint is a 404.
	if _, err := c.UserOverview(ctx, "huggingface"); !errors.Is(err, forge.ErrNotFound) || !strings.Contains(err.Error(), "This user does not exist") {
		t.Errorf("org as user: %v", err)
	}
	s, err = c.UserSocials(ctx, "julien-c")
	if err != nil || s.Owner != "julien-c" || s.Handles["github"] != "julien-c" || s.Handles["linkedin"] != "julienchaumond" || s.Handles["bluesky"] != "julien-c.hf.co" {
		t.Errorf("user socials = %+v %v", s, err)
	}
	for _, h := range srv.Hits() {
		if h.Header.Get("Authorization") != "" {
			t.Error("anonymous client sent Authorization")
		}
	}
}

func TestSearchOrgs(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/quicksearch?type=org", forgetest.Replay(t, "hf_quicksearch_org.json", ""))
	hits, err := c.SearchOrgs(ctx, "huggingface", 0)
	if err != nil || len(hits) != 3 || hits[1].Name != "HuggingFaceTB" || hits[0].Fullname != "Hugging Face" {
		t.Fatalf("hits = %+v %v", hits, err)
	}
	if q := srv.Hits()[0].Query; q.Get("q") != "huggingface" || q.Get("limit") != "20" {
		t.Errorf("query %v", q)
	}
	if _, err := c.SearchOrgs(ctx, " ", 5); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("empty term: %v", err)
	}
}

func TestOrgMembers(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/organizations/huggingface/members", forgetest.Route{Header: next("https://huggingface.co/api/organizations/huggingface/members?limit=1000&cursor=abc"), Body: forgetest.Read(t, "hf_org_members.json")})
	srv.Handle("/api/organizations/huggingface/members?cursor=abc", jsonRoute(`[{"user":"example-user-3","type":"user"},{"fullname":"no user"}]`))
	srv.Handle("/api/organizations/closed/members", status(401, `{"error":"Invalid username or password."}`))
	srv.Handle("/api/organizations/forbidden/members", status(403, `{"error":"You are not a member"}`))
	ms, l, err := c.OrgMembers(ctx, "huggingface")
	if err != nil || len(ms) != 3 || l.Pages != 2 || l.Skipped != 1 || ms[0].User != "example-user-1" || ms[0].Fullname != "Example User 1" || ms[0].Type != "user" {
		t.Fatalf("members=%+v listing=%+v err=%v", ms, l, err)
	}
	if q := srv.Hits()[0].Query; q.Get("limit") != "1000" {
		t.Errorf("limit %v", q)
	}
	// Members not public: ErrAuth, not the repo rule's ErrNotFound.
	for _, org := range []string{"closed", "forbidden"} {
		if _, _, err := c.OrgMembers(ctx, org); !errors.Is(err, forge.ErrAuth) || errors.Is(err, forge.ErrNotFound) {
			t.Errorf("%s: %v", org, err)
		}
	}
}

func TestModelsExpandAndCursor(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/models?author=huggingface", forgetest.Route{Header: next("https://huggingface.co/api/models?author=huggingface&limit=1000&cursor=eyJ9"), Body: forgetest.Read(t, "hf_models_expand.json")})
	srv.Handle("/api/models?author=huggingface&cursor=eyJ9", jsonRoute(`[]`))
	rs, l, err := c.Repos(ctx, Models, "huggingface")
	if err != nil || len(rs) != 2 || l.Pages != 2 || l.Truncated {
		t.Fatalf("models=%+v listing=%+v err=%v", rs, l, err)
	}
	r := rs[1]
	if r.Kind != Models || r.Key() != "models/huggingface/CodeBERTa-language-id" || r.SHA != "67e92a99a7979ff21a168fb147fcc464bfd2f82c" || r.LastModified == "" || r.CreatedAt == "" ||
		r.Private || r.NeedsAccess() || !r.XetEnabled || len(r.Siblings) != 5 || r.Siblings[2].Name != "config.json" {
		t.Errorf("model = %+v", r)
	}
	q := srv.Hits()[0].Query
	if q.Get("limit") != "1000" || len(q["expand[]"]) != len(modelExpand) {
		t.Errorf("query %v", q)
	}
	for _, e := range q["expand[]"] {
		if e == "usedStorage" || e == "siblings" {
			t.Errorf("expand %q requested", e)
		}
	}
}

// Without expand[] the model list has no sha: the field stays empty, never
// guessed.
func TestModelsDefaultFields(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/models", forgetest.Replay(t, "hf_models_author.json", ""))
	rs, _, err := c.Repos(ctx, Models, "huggingface")
	if err != nil || len(rs) != 2 || rs[0].SHA != "" || rs[0].ID != "huggingface/Qwen4-35B-A3B-processor" || rs[0].CreatedAt == "" {
		t.Fatalf("models=%+v err=%v", rs, err)
	}
}

func TestDatasetsAndSpacesFallback(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/datasets?author=huggingface", forgetest.Replay(t, "hf_datasets_author.json", ""))
	// Routes match a parameter's full value list, so the 400 route names every
	// expand[] value the client sends.
	withExpand := url.Values{"author": {"huggingface"}, "expand[]": spaceExpand}
	srv.Handle("/api/spaces?"+withExpand.Encode(), status(400, string(forgetest.Read(t, "hf_400_expand.json"))))
	srv.Handle("/api/spaces?author=huggingface", forgetest.Replay(t, "hf_spaces_author.json", ""))
	ds, _, err := c.Repos(ctx, Datasets, "huggingface")
	if err != nil || len(ds) != 1 || ds[0].Key() != "datasets/huggingface/documentation-images" || ds[0].SHA != "38373b030ec8f7ed437e1bb829115c8e86990c8d" || ds[0].Author != "huggingface" || ds[0].NeedsAccess() || ds[0].LastModified == "" {
		t.Fatalf("datasets=%+v err=%v", ds, err)
	}
	if _, ok := srv.Hits()[0].Query["expand[]"]; ok {
		t.Error("datasets sent expand[]")
	}
	sp, l, err := c.Repos(ctx, Spaces, "huggingface")
	if err != nil || len(sp) != 2 || sp[0].Key() != "spaces/huggingface/moe-blogpost" || sp[0].SDK != "docker" || sp[1].SDK != "static" || l.Pages != 1 {
		t.Fatalf("spaces=%+v listing=%+v err=%v", sp, l, err)
	}
	hits := srv.Hits()
	if len(hits) != 3 || len(hits[1].Query["expand[]"]) == 0 || len(hits[2].Query["expand[]"]) != 0 {
		t.Errorf("fallback hits %v", hits)
	}
}

func TestModelsBadExpandIsAnError(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/models", status(400, string(forgetest.Read(t, "hf_400_expand.json"))))
	_, _, err := c.Repos(ctx, Models, "huggingface")
	if forge.StatusOf(err) != 400 || !strings.Contains(err.Error(), "Invalid option") {
		t.Fatalf("err = %v", err)
	}
	if len(srv.Hits()) != 1 {
		t.Error("models retried without expand")
	}
	for _, bad := range []string{"", "a/b", "a&author=b", "..", "a?x"} {
		if _, _, err := c.Repos(ctx, Models, bad); !errors.Is(err, forge.ErrBadName) {
			t.Errorf("author %q: %v", bad, err)
		}
	}
	if _, _, err := c.Repos(ctx, Kind("kernels"), "x"); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("bad kind: %v", err)
	}
}

func TestSingleRepos(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/models/openai-community/gpt2", jsonRoute(`{"id":"openai-community/gpt2","sha":"607a30d783dfa663caf39e06633721c8d4cfcd7e","gated":false}`))
	srv.Handle("/api/models/openai-community/gpt2?blobs=true", forgetest.Replay(t, "hf_model.json", ""))
	srv.Handle("/api/spaces/huggingface/moe-blogpost", forgetest.Replay(t, "hf_space.json", ""))
	srv.Handle("/api/models/example-org/missing", status(401, string(forgetest.Read(t, "hf_401_missing_repo.json")), "Www-Authenticate", `Bearer realm="Authentication required"`))
	srv.Handle("/api/models/example-org/gated", jsonRoute(`{"id":"example-org/gated","gated":"manual","siblings":[{"rfilename":"config.json"}]}`))
	r, err := c.Repo(ctx, Models, "openai-community/gpt2")
	if err != nil || r.Key() != "models/openai-community/gpt2" || len(r.Siblings) != 0 {
		t.Fatalf("repo = %+v %v", r, err)
	}
	r, err = c.RepoFiles(ctx, Models, "openai-community/gpt2")
	if err != nil || r.UsedStorage != 11977009063 || r.Author != "openai-community" || len(r.Siblings) != 4 {
		t.Fatalf("repo files = %+v %v", r, err)
	}
	sb := r.Siblings[1]
	if sb.Name != "64-8bits.tflite" || sb.BlobID == "" || sb.Size != 125162496 || sb.LFS == nil || len(sb.LFS.SHA256) != 64 || sb.LFS.PointerSize != 134 || r.Siblings[0].LFS != nil {
		t.Errorf("sibling = %+v", sb)
	}
	sp, err := c.Repo(ctx, Spaces, "huggingface/moe-blogpost")
	if err != nil || sp.SDK != "docker" || sp.Host != "https://huggingface-moe-blogpost.hf.space" || sp.Subdomain != "huggingface-moe-blogpost" || sp.Key() != "spaces/huggingface/moe-blogpost" || sp.SHA == "" {
		t.Errorf("space = %+v %v", sp, err)
	}
	// 401 on a repo means absent or private, not "needs a token".
	_, err = c.Repo(ctx, Models, "example-org/missing")
	if !errors.Is(err, forge.ErrNotFound) || errors.Is(err, forge.ErrAuth) || forge.StatusOf(err) != 401 {
		t.Errorf("missing repo: %v", err)
	}
	g, err := c.Repo(ctx, Models, "example-org/gated")
	if err != nil || !g.NeedsAccess() || g.Gated != "manual" {
		t.Errorf("gated metadata = %+v %v", g, err)
	}
	for _, bad := range []string{"one", "a/b/c", "a/..", "/b"} {
		if _, err := c.Repo(ctx, Models, bad); !errors.Is(err, forge.ErrBadName) {
			t.Errorf("id %q: %v", bad, err)
		}
	}
}

func TestClassify(t *testing.T) {
	srv := forgetest.New(t)
	srv.Handle("/api/models/o/gated/tree/main", status(403, `{"error":"Access to model o/gated is restricted."}`, "X-Error-Code", "GatedRepo"))
	srv.Handle("/api/models/o/gated2/tree/main", status(403, `{"error":"This repository is gated. You must be authenticated to access it."}`))
	srv.Handle("/api/models/o/rev/tree/nope", status(404, `{"error":"Invalid rev id: nope"}`, "X-Error-Code", "RevisionNotFound"))
	srv.Handle("/api/models/o/badtoken", status(401, `{"error":"Invalid credentials in Authorization header"}`))
	srv.Handle("/api/models/o/limited", status(429, `{"error":"rate limited"}`, "Ratelimit", `"api";r=0;t=42`, "Ratelimit-Policy", `"fixed window";"api";q=500;w=300`))
	anon, _ := New(forgetest.Plain{}, srv.URL, "")
	authed, _ := New(forgetest.Plain{}, srv.URL, "synthetic-token")
	if _, _, err := anon.Tree(ctx, Models, "o/gated", "main"); !errors.Is(err, forge.ErrGated) {
		t.Errorf("GatedRepo code: %v", err)
	}
	if _, _, err := anon.Tree(ctx, Models, "o/gated2", "main"); !errors.Is(err, forge.ErrGated) {
		t.Errorf("gated message: %v", err)
	}
	if _, _, err := anon.Tree(ctx, Models, "o/rev", "nope"); !errors.Is(err, forge.ErrNotFound) {
		t.Errorf("revision: %v", err)
	}
	if _, err := anon.Repo(ctx, Models, "o/badtoken"); !errors.Is(err, forge.ErrNotFound) {
		t.Errorf("anonymous 401: %v", err)
	}
	// With a token, a 401 naming the credentials is the token's fault.
	if _, err := authed.Repo(ctx, Models, "o/badtoken"); !errors.Is(err, forge.ErrAuth) {
		t.Errorf("rejected token: %v", err)
	}
	_, err := anon.Repo(ctx, Models, "o/limited")
	if !errors.Is(err, forge.ErrRateLimited) || forge.RetryAfterOf(err) != 42*time.Second {
		t.Errorf("429: %v retry %v", err, forge.RetryAfterOf(err))
	}
}

func TestTokenOnlyToBase(t *testing.T) {
	srv, c := setup(t, "synthetic-token")
	srv.Handle("/api/models?author=o", forgetest.Route{Header: next("https://cdn.example/api/models?author=o&cursor=x"), Body: []byte(`[{"id":"o/a"}]`)})
	rs, l, err := c.Repos(ctx, Models, "o")
	if err != nil || len(rs) != 1 || !l.Truncated || !strings.Contains(l.Reason, "refused") {
		t.Fatalf("models=%v listing=%+v err=%v", rs, l, err)
	}
	for _, h := range srv.Hits() {
		if h.Header.Get("Authorization") != "Bearer synthetic-token" {
			t.Errorf("auth header %q", h.Header.Get("Authorization"))
		}
	}
}

func TestRefsCommitsTree(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/models/openai-community/gpt2/refs?include_prs=true", forgetest.Replay(t, "hf_refs.json", ""))
	srv.Handle("/api/models/openai-community/gpt2/commits/main?p=0", forgetest.Replay(t, "hf_commits.json", ""))
	srv.Handle("/api/models/openai-community/gpt2/tree/main", forgetest.Route{Header: next("https://huggingface.co/api/models/openai-community/gpt2/tree/main?recursive=true&limit=1000&cursor=c2"), Body: forgetest.Read(t, "hf_tree.json")})
	srv.Handle("/api/models/openai-community/gpt2/tree/main?cursor=c2", jsonRoute(`[{"type":"file","oid":"ab","size":3,"path":"README.md"}]`))
	refs, err := c.Refs(ctx, Models, "openai-community/gpt2")
	if err != nil || len(refs.Branches) != 1 || refs.Branches[0].Ref != "refs/heads/main" || len(refs.PullRequests) != 2 || refs.PullRequests[0].Ref != "refs/pr/202" || refs.PullRequests[0].TargetCommit == "" {
		t.Fatalf("refs = %+v %v", refs, err)
	}
	cs, l, err := c.Commits(ctx, Models, "openai-community/gpt2", "main")
	if err != nil || len(cs) != 2 || l.Pages != 1 || cs[0].ID != "607a30d783dfa663caf39e06633721c8d4cfcd7e" || cs[0].Authors[0].User != "example-user-1" || cs[0].Date == "" || cs[0].Title == "" {
		t.Fatalf("commits = %+v %+v %v", cs, l, err)
	}
	tr, l, err := c.Tree(ctx, Models, "openai-community/gpt2", "main")
	if err != nil || len(tr) != 4 || l.Pages != 2 {
		t.Fatalf("tree = %+v %+v %v", tr, l, err)
	}
	if tr[0].Type != "directory" || tr[2].LFS == nil || tr[2].LFS.OID != "c966da3b74697803352ca7c6f2f220e7090a557b619de9da0c6b34d89f7825c1" || tr[2].XetHash == "" || tr[1].LFS != nil {
		t.Errorf("tree entries = %+v", tr)
	}
	if q := srv.Hits()[2].Query; q.Get("recursive") != "true" || q.Get("limit") != "1000" {
		t.Errorf("tree query %v", q)
	}
}

// A PR or convert ref holds slashes. The Hub wants them as %2F inside one
// segment, and a dot segment is still refused.
func TestRevisionWithSlashes(t *testing.T) {
	srv, c := setup(t, "")
	srv.Handle("/api/models/o/m/tree/refs%2Fpr%2F7", jsonRoute(`[{"type":"file","oid":"ab","size":3,"path":"app.py"}]`))
	srv.Handle("/api/datasets/o/d/commits/refs%2Fconvert%2Fparquet?p=0", jsonRoute(`[{"id":"c1"}]`))
	tr, _, err := c.Tree(ctx, Models, "o/m", "refs/pr/7")
	if err != nil || len(tr) != 1 || tr[0].Path != "app.py" {
		t.Fatalf("tree = %+v %v", tr, err)
	}
	cs, _, err := c.Commits(ctx, Datasets, "o/d", "refs/convert/parquet")
	if err != nil || len(cs) != 1 {
		t.Fatalf("commits = %+v %v", cs, err)
	}
	if _, _, err := c.Tree(ctx, Models, "o/m", "refs/../x"); !errors.Is(err, forge.ErrBadName) {
		t.Errorf("dot segment: %v", err)
	}
}

// A full commits page with no Link moves on with p+1 until a short page.
func TestCommitsPageIndex(t *testing.T) {
	srv, c := setup(t, "")
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < listLimit; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"id":"c` + itoa(i) + `"}`)
	}
	b.WriteString("]")
	srv.Handle("/api/datasets/o/d/commits/main?p=0", jsonRoute(b.String()))
	srv.Handle("/api/datasets/o/d/commits/main?p=1", jsonRoute(`[{"id":"last"}]`))
	cs, l, err := c.Commits(ctx, Datasets, "o/d", "main")
	if err != nil || len(cs) != listLimit+1 || l.Pages != 2 {
		t.Fatalf("commits=%d listing=%+v err=%v", len(cs), l, err)
	}
}

func TestGatedShapes(t *testing.T) {
	for in, want := range map[string]Gated{`false`: "", `null`: "", `true`: "true", `"auto"`: "auto", `"manual"`: "manual", `"false"`: ""} {
		var g Gated
		if err := json.Unmarshal([]byte(in), &g); err != nil || g != want {
			t.Errorf("%s -> %q %v", in, g, err)
		}
	}
	var g Gated
	if err := json.Unmarshal([]byte(`{}`), &g); err == nil {
		t.Error("object accepted")
	}
}

func readSample(f *testing.F, name string) []byte {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		f.Fatal(err)
	}
	return b
}

// FuzzRepoPage fuzzes the Link-cursor page decoder on repo lists.
func FuzzRepoPage(f *testing.F) {
	for _, s := range []string{"hf_models_author.json", "hf_models_expand.json", "hf_datasets_author.json", "hf_spaces_author.json"} {
		f.Add(readSample(f, s), `<https://huggingface.co/api/models?author=x&cursor=abc>; rel="next"`)
	}
	f.Add([]byte(`[{"id":"a/b","gated":"manual","siblings":[{"rfilename":"x","lfs":{"sha256":"y"}}]}]`), "")
	base, _ := url.Parse("https://huggingface.co/api/models?author=x&limit=1000")
	f.Fuzz(func(t *testing.T, body []byte, link string) {
		items, next, err := linkPage[Repo](&forge.Page{URL: base, Header: http.Header{"Link": {link}}, Body: body})
		if err != nil {
			return
		}
		if next != "" && (len(items) == 0 || !strings.Contains(link, next)) {
			t.Fatalf("next %q not from the Link header", next)
		}
		for i := range items {
			_ = repoKey(items[i])
			_ = items[i].NeedsAccess()
		}
	})
}

// FuzzObjects fuzzes the single-object decoders with custom unmarshalers.
func FuzzObjects(f *testing.F) {
	for _, s := range []string{"hf_org_socials.json", "hf_user_socials.json", "hf_model.json", "hf_space.json", "hf_refs.json", "hf_user_overview.json", "hf_org_overview.json"} {
		f.Add(readSample(f, s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		var s Socials
		if json.Unmarshal(body, &s) == nil {
			for k, v := range s.Handles {
				if v == "" {
					t.Fatalf("empty handle for %q", k)
				}
			}
		}
		var r Repo
		_ = json.Unmarshal(body, &r)
		var refs Refs
		_ = json.Unmarshal(body, &refs)
		var u UserOverview
		_ = json.Unmarshal(body, &u)
	})
}
