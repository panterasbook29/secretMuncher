package selfhosted

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Jenkins listing limits (SPEC 6).
const (
	JenkinsPageSize    = 500
	JenkinsMaxPages    = 10
	JenkinsMaxFolders  = 20
	JenkinsMaxConsoles = 50
	JenkinsConsoleCap  = 2 << 20
	JenkinsConsoleTime = 120 * time.Second
)

const (
	jenkinsBuildTree = "lastBuild[number,timestamp,result,url,actions[remoteUrls]]"
	jenkinsLeafTree  = "_class,name,url,color"
)

// JenkinsTree is the tree= value for one page of jobs, nesting three levels of
// folders in one request. Deeper folders are walked with their own request.
func JenkinsTree(start, end int) string {
	l3 := "jobs[" + jenkinsLeafTree + "]"
	l2 := "jobs[" + jenkinsLeafTree + "," + jenkinsBuildTree + "," + l3 + "]"
	l1 := "jobs[" + jenkinsLeafTree + "," + jenkinsBuildTree + "," + l2 + "]"
	return l1 + "{" + strconv.Itoa(start) + "," + strconv.Itoa(end) + "}"
}

// JenkinsAPIPath is the api/json path under a base path ("/" for the root or a
// folder path), with the tree escaped.
func JenkinsAPIPath(base string, start, end int) string {
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	return base + "api/json?tree=" + url.QueryEscape(JenkinsTree(start, end))
}

// JenkinsBuild is a job's last build.
type JenkinsBuild struct {
	Number    int
	Timestamp time.Time
	Result    string
}

// JenkinsJob is one job or folder.
type JenkinsJob struct {
	Class      string
	Name       string // full name, folders joined with "/"
	Path       string // URL path on the probed origin, ends in "/"
	Color      string
	Folder     bool
	Walked     bool // a folder whose children were in the same answer
	LastBuild  *JenkinsBuild
	RemoteURLs []StrippedURL // SCM remotes, userinfo stripped
}

type jenkinsNode struct {
	Class     string          `json:"_class"`
	Name      string          `json:"name"`
	URL       string          `json:"url"`
	Color     string          `json:"color"`
	LastBuild json.RawMessage `json:"lastBuild"`
	Jobs      *[]jenkinsNode  `json:"jobs"`
}

type jenkinsBuildJSON struct {
	Number    int             `json:"number"`
	Timestamp json.RawMessage `json:"timestamp"`
	Result    *string         `json:"result"`
	Actions   []struct {
		RemoteURLs []string `json:"remoteUrls"`
	} `json:"actions"`
}

var jenkinsFolderClasses = map[string]bool{
	"com.cloudbees.hudson.plugins.folder.Folder":                            true,
	"jenkins.branch.OrganizationFolder":                                     true,
	"org.jenkinsci.plugins.workflow.multibranch.WorkflowMultiBranchProject": true,
}

// ParseJenkinsJobs decodes one api/json answer. A 200 without X-Jenkins and
// without _class came from a fronting proxy (ci.jenkins.io serves a static {}),
// which is ErrProxyStub, never "0 jobs". Job URLs are built from Jenkins' root
// URL setting, so only their path is kept, on the probed origin.
func ParseJenkinsJobs(h http.Header, body []byte, parent string) ([]JenkinsJob, error) {
	var top jenkinsNode
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, fmt.Errorf("jenkins api/json: %w", err)
	}
	if _, ok := headerPresent(h, "X-Jenkins"); !ok && top.Class == "" {
		return nil, ErrProxyStub
	}
	if top.Jobs == nil {
		return nil, nil
	}
	var out []JenkinsJob
	walkJenkins(*top.Jobs, parent, &out)
	return out, nil
}

func walkJenkins(nodes []jenkinsNode, parent string, out *[]JenkinsJob) {
	for _, n := range nodes {
		path, ok := jenkinsJobPath(n.URL)
		if !ok || n.Name == "" {
			continue
		}
		name := n.Name
		if parent != "" {
			name = parent + "/" + n.Name
		}
		j := JenkinsJob{Class: n.Class, Name: name, Path: path, Color: n.Color}
		j.Folder = jenkinsFolderClasses[n.Class] || n.Jobs != nil
		j.Walked = n.Jobs != nil
		j.LastBuild, j.RemoteURLs = parseJenkinsBuild(n.LastBuild)
		*out = append(*out, j)
		if n.Jobs != nil {
			walkJenkins(*n.Jobs, name, out)
		}
	}
}

func parseJenkinsBuild(raw json.RawMessage) (*JenkinsBuild, []StrippedURL) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var b jenkinsBuildJSON
	if json.Unmarshal(raw, &b) != nil {
		return nil, nil
	}
	out := &JenkinsBuild{Number: b.Number, Timestamp: jenkinsTime(b.Timestamp)}
	if b.Result != nil {
		out.Result = *b.Result
	}
	var remotes []StrippedURL
	seen := map[string]bool{}
	for _, a := range b.Actions {
		for _, r := range a.RemoteURLs {
			s := StripUserinfo(r)
			if s.URL != "" && !seen[s.URL] {
				seen[s.URL] = true
				remotes = append(remotes, s)
			}
		}
	}
	return out, remotes
}

// jenkinsTime reads a build timestamp. Its JSON type is UNVERIFIED (SPEC 16):
// epoch milliseconds as a number is expected, and a numeric string or an
// RFC 3339 string are accepted too. Anything else is the zero time.
func jenkinsTime(raw json.RawMessage) time.Time {
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&n) == nil {
		if ms, err := n.Int64(); err == nil && ms > 0 {
			return time.UnixMilli(ms).UTC()
		}
		return time.Time{}
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return time.Time{}
	}
	if ms, err := strconv.ParseInt(s, 10, 64); err == nil && ms > 0 {
		return time.UnixMilli(ms).UTC()
	}
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// jenkinsDenied are path segments this package never requests (SPEC 6).
var jenkinsDenied = map[string]bool{
	"script": true, "scripttext": true, "manage": true, "credentials": true, "configure": true,
	"build": true, "buildwithparameters": true, "dodelete": true, "config.xml": true,
	"computer": true, "pluginmanager": true, "cli": true, "login": true, "logout": true,
}

// jenkinsJobPath keeps the path of a job URL when it has the shape of one:
// an optional context path, then job/<name> pairs. Anything else (a hostile
// server pointing "url" at /script, say) is dropped. Segments are checked
// decoded and returned escaped, so an encoded `?`, `#` or `/` in a job name
// can not turn into a query, a fragment or another path once the console URL
// is built from it.
func jenkinsJobPath(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	segs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	for i, s := range segs {
		d, err := url.PathUnescape(s)
		if err != nil {
			return "", false
		}
		segs[i] = d
	}
	first := -1
	for i, s := range segs {
		if s == "job" {
			first = i
			break
		}
	}
	if first < 0 || (len(segs)-first)%2 != 0 {
		return "", false
	}
	for i, s := range segs {
		// Jenkins item names never hold a slash, so an encoded one is hostile.
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, `/\`) || jenkinsDenied[strings.ToLower(s)] {
			return "", false
		}
		if i >= first && (i-first)%2 == 0 && s != "job" {
			return "", false
		}
		segs[i] = url.PathEscape(s)
	}
	return "/" + strings.Join(segs, "/") + "/", true
}

// ListJenkins walks the job tree of an anonymous-readable Jenkins: pages of 500
// at the root, then folders the first answer could not nest, up to
// JenkinsMaxFolders folder requests. Jobs become ci_job items keyed
// `<host>/<job path>`.
func ListJenkins(ctx context.Context, g Getter, origin *url.URL) (Listing, []JenkinsJob, error) {
	var l Listing
	var all []JenkinsJob
	queue := []JenkinsJob{{Path: "/"}}
	folders := 0
	for len(queue) > 0 {
		base := queue[0]
		queue = queue[1:]
		if base.Path != "/" {
			if folders >= JenkinsMaxFolders {
				return finishJenkins(incomplete(l, fmt.Sprintf("folder walk capped at %d", JenkinsMaxFolders)), origin, all), all, nil
			}
			folders++
		}
		jobs, stop, err := jenkinsPages(ctx, g, origin, base, &l)
		all = append(all, jobs...)
		if err != nil || stop {
			return finishJenkins(l, origin, all), all, err
		}
		for _, j := range jobs {
			if j.Folder && !j.Walked {
				queue = append(queue, j)
			}
		}
	}
	return finishJenkins(l, origin, all), all, nil
}

// jenkinsPages reads every page under one base path.
func jenkinsPages(ctx context.Context, g Getter, origin *url.URL, base JenkinsJob, l *Listing) (jobs []JenkinsJob, stop bool, err error) {
	for start := 0; ; start += JenkinsPageSize {
		if start/JenkinsPageSize >= JenkinsMaxPages {
			*l = incomplete(*l, fmt.Sprintf("capped at %d pages of %d jobs", JenkinsMaxPages, JenkinsPageSize))
			return jobs, true, nil
		}
		r, err := g.Get(ctx, origin.String()+JenkinsAPIPath(base.Path, start, start+JenkinsPageSize), map[string]string{"Accept": acceptJSON})
		if err != nil {
			*l = incomplete(*l, "request failed")
			return jobs, true, err
		}
		l.Pages++
		if r.Status != http.StatusOK {
			var e error
			*l, e = stopList(*l, r.Status, r.Header)
			return jobs, true, e
		}
		if r.Truncated {
			*l = incomplete(*l, "page over the size cap")
			return jobs, true, ErrTruncated
		}
		page, err := ParseJenkinsJobs(r.Header, r.Body, base.Name)
		if err != nil {
			*l = incomplete(*l, "api/json is not a Jenkins answer")
			return jobs, true, err
		}
		if l.State == "" {
			l.State = StateOpen
			if len(page) == 0 {
				l.State = StateEmpty
			}
		}
		jobs = append(jobs, page...)
		if topLevel(page, base.Name) < JenkinsPageSize {
			return jobs, false, nil
		}
	}
}

func topLevel(jobs []JenkinsJob, parent string) int {
	n := 0
	for _, j := range jobs {
		rest := strings.TrimPrefix(j.Name, parent+"/")
		if parent == "" {
			rest = j.Name
		}
		if !strings.Contains(rest, "/") {
			n++
		}
	}
	return n
}

func finishJenkins(l Listing, origin *url.URL, jobs []JenkinsJob) Listing {
	for _, j := range jobs {
		if j.Folder {
			continue
		}
		data := map[string]any{"class": j.Class, "color": j.Color, "scope": "company"}
		var last time.Time
		if j.LastBuild != nil {
			data["last_build"] = j.LastBuild.Number
			data["last_result"] = j.LastBuild.Result
			last = j.LastBuild.Timestamp
		}
		var remotes, secrets []string
		for _, r := range j.RemoteURLs {
			remotes = append(remotes, r.URL)
			if r.HadSecret {
				secrets = append(secrets, r.Masked)
			}
		}
		if len(remotes) > 0 {
			data["remote_urls"] = remotes
		}
		if len(secrets) > 0 {
			data["remote_url_secrets"] = secrets
		}
		l.Items = append(l.Items, Item{
			Kind: "ci_job", Key: RepoKey(origin, strings.Trim(j.Path, "/")), Name: j.Name, Path: j.Path,
			WebURL: origin.String() + j.Path, LastActivity: last, Data: data,
		})
	}
	return l
}

// ConsolePath is the console text of a job's last build.
func (j JenkinsJob) ConsolePath() string { return j.Path + "lastBuild/consoleText" }

// JenkinsConsole fetches the last build's console text, capped at 2 MiB. A
// truncated log is returned with truncated set: the head is still worth a
// scan, and the caller writes the gap. ok is false when the job has no build.
func JenkinsConsole(ctx context.Context, d Doer, origin *url.URL, j JenkinsJob) (body []byte, truncated, ok bool, err error) {
	if _, valid := jenkinsJobPath(j.Path); !valid || j.Folder {
		return nil, false, false, fmt.Errorf("jenkins console: %w", ErrCrossOrigin)
	}
	r, err := d.Do(ctx, Request{URL: origin.String() + j.ConsolePath(), Accept: "text/plain", MaxBytes: JenkinsConsoleCap, Timeout: JenkinsConsoleTime})
	if r == nil {
		return nil, false, false, err
	}
	if r.Status == http.StatusNotFound {
		return nil, false, false, nil
	}
	if r.Status != http.StatusOK {
		return nil, false, false, fmt.Errorf("jenkins console: HTTP %d", r.Status)
	}
	if _, isJenkins := headerPresent(r.Header, "X-Jenkins"); !isJenkins && looksHTML(r.Body) {
		return nil, false, false, fmt.Errorf("jenkins console: %w", ErrNotProduct)
	}
	return r.Body, r.Truncated, true, err
}
