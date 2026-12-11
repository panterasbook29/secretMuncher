package manifest

import (
	"regexp"
	"strings"
)

// Publish commands, found in workflow "run" scripts and .gitlab-ci.yml
// "script" lines. The patterns are RE2 (linear time) and anchored on a
// command boundary so "mydocker push" does not match.
var (
	reDockerPush  = regexp.MustCompile(`(?:^|[\s;&|(` + "`" + `])(?:docker|podman)\s+(?:image\s+)?push\s+((?:-{1,2}[A-Za-z-]+\s+)*)([^\s;&|'"` + "`" + `)]+)`)
	reDockerBuild = regexp.MustCompile(`(?:^|[\s;&|(])(?:docker|podman)\s+(?:buildx\s+)?build\s`)
	rePushFlag    = regexp.MustCompile(`\s--push(?:\s|$|=true)`)
	reTagFlag     = regexp.MustCompile(`(?:^|\s)(?:-t|--tag)(?:=|\s+)["']?([^\s"';&|]+)`)
	reNpmPublish  = regexp.MustCompile(`(?:^|[\s;&|(])(?:npm|pnpm|yarn(?:\s+npm)?)\s+publish\b`)
	rePyPublish   = regexp.MustCompile(`(?:^|[\s;&|(])(?:twine\s+upload|poetry\s+publish|flit\s+publish|uv\s+publish|hatch\s+publish)\b`)
	reNpmRegFlag  = regexp.MustCompile(`--registry[=\s]+["']?([^\s"';&|]+)`)
	rePyRegFlag   = regexp.MustCompile(`--(?:repository-url|publish-url|repo)[=\s]+["']?([^\s"';&|]+)`)
)

// parseWorkflow reads a GitHub Actions workflow (actions is true) or a
// .gitlab-ci.yml. There is no YAML library: commands are matched line by
// line, and the few action inputs needed are read by indentation, which is
// how every workflow in practice is written. Flow mappings, anchors and
// other YAML shapes yield nothing.
func parseWorkflow(b *builder, text string, actions bool) {
	ls := lines(text)
	for _, t := range shellLines(ls) {
		commandLine(b, t)
	}
	if !actions {
		return
	}
	for i, l := range ls {
		action, keyIndent, ok := usesLine(l)
		if !ok {
			continue
		}
		with := stepWith(ls, i, keyIndent)
		switch {
		case strings.HasPrefix(action, "docker/build-push-action"):
			field := "build"
			if push := strings.ToLower(scalar(with["push"])); push == "true" || strings.Contains(push, "${{") {
				field = "build-push"
				b.publishes("docker")
			}
			for _, item := range listItems(with["tags"]) {
				b.imageRef(field, item)
			}
		case strings.HasPrefix(action, "docker/metadata-action"):
			for _, item := range listItems(with["images"]) {
				if strings.HasPrefix(item, "name=") {
					item, _, _ = strings.Cut(strings.TrimPrefix(item, "name="), ",")
				} else if strings.Contains(item, "=") {
					continue
				}
				b.imageRef("metadata", item)
			}
		case strings.HasPrefix(action, "docker/login-action"):
			if h, ok := hostPort(scalar(with["registry"])); ok && !publicRegistries[h] && !dockerHub[h] {
				b.registry(Host{Host: h, Kind: "docker", Field: "docker/login-action"})
			}
		case strings.HasPrefix(action, "pypa/gh-action-pypi-publish"):
			b.publishes("pypi")
			for _, k := range []string{"repository-url", "repository_url"} {
				b.pyIndex("gh-action-pypi-publish", scalar(with[k]))
			}
		case strings.HasPrefix(action, "js-devtools/npm-publish"):
			b.publishes("npm")
			if h, ok := urlHost(scalar(with["registry"])); ok && !publicNpm[h] {
				b.registry(Host{Host: h, Kind: "npm", Field: "npm-publish action"})
			}
		}
	}
}

// shellLines trims the lines, drops comment lines, and joins a command
// continued with a trailing backslash into one line.
func shellLines(ls []string) []string {
	var out []string
	var cur strings.Builder // linear even for 256 KB of continuations
	for _, l := range ls {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasSuffix(t, `\`) {
			cur.WriteString(strings.TrimSuffix(t, `\`))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(t)
		out = append(out, cur.String())
		cur.Reset()
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// commandLine records publish commands on one script line.
func commandLine(b *builder, t string) {
	if reDockerBuild.MatchString(t) && rePushFlag.MatchString(t) {
		b.publishes("docker")
		for _, m := range reTagFlag.FindAllStringSubmatch(t, -1) {
			b.imageRef("build-push", m[1])
		}
	}
	for _, m := range reDockerPush.FindAllStringSubmatch(t, -1) {
		// A push of an image named only by a variable ("$CI_REGISTRY_IMAGE")
		// still publishes, even though the image itself is unknown.
		if b.imageRef("push", m[2]) || !strings.HasPrefix(m[2], "-") {
			b.publishes("docker")
		}
	}
	if reNpmPublish.MatchString(t) {
		b.publishes("npm")
		if m := reNpmRegFlag.FindStringSubmatch(t); m != nil {
			if h, ok := urlHost(m[1]); ok && !publicNpm[h] {
				b.registry(Host{Host: h, Kind: "npm", Field: "npm publish --registry"})
			}
		}
	}
	if rePyPublish.MatchString(t) {
		b.publishes("pypi")
		if m := rePyRegFlag.FindStringSubmatch(t); m != nil {
			b.pyIndex("publish --repository-url", m[1])
		}
	}
}

var reUses = regexp.MustCompile(`^(\s*)(-\s+)?uses:\s*["']?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@`)

// usesLine matches "uses: owner/action@ref" and returns the lower-cased
// action and the indentation of the step's keys.
func usesLine(l string) (action string, keyIndent int, ok bool) {
	m := reUses.FindStringSubmatch(l)
	if m == nil {
		return "", 0, false
	}
	return strings.ToLower(m[3]), len(m[1]) + len(m[2]), true
}

// stepWith returns the "with:" inputs of the step whose "uses:" is on line
// i. A step's keys all sit at keyIndent. The step starts at the "- " line
// and ends at the first non-blank line indented less than its keys.
func stepWith(ls []string, i, keyIndent int) map[string]yamlValue {
	start := i
	if !strings.HasPrefix(strings.TrimSpace(ls[i]), "-") {
		for j := i - 1; j >= 0; j-- {
			if blank(ls[j]) {
				continue
			}
			ind := indent(ls[j])
			if sameKeyUses(ls[j], keyIndent) {
				break
			}
			if ind >= keyIndent {
				continue
			}
			if t := strings.TrimSpace(ls[j]); strings.HasPrefix(t, "- ") && ind+2+indent(t[2:]) == keyIndent {
				start = j
			}
			break
		}
	}
	end := i + 1
	for end < len(ls) && (blank(ls[end]) || indent(ls[end]) >= keyIndent) && !sameKeyUses(ls[end], keyIndent) {
		end++
	}
	for j := start; j < end; j++ {
		k, rest, ok := yamlKey(ls[j], keyIndent)
		if ok && k == "with" && strings.TrimSpace(rest) == "" {
			return yamlMap(ls[j+1:end], keyIndent)
		}
	}
	return nil
}

// sameKeyUses reports a "uses:" key at exactly keyIndent. One step mapping
// cannot hold two, so a second one bounds the step. Without that bound, a
// file of unindented "uses:" lines would rescan the whole file per line.
func sameKeyUses(l string, keyIndent int) bool {
	return len(l) > keyIndent && indent(l) == keyIndent && strings.HasPrefix(l[keyIndent:], "uses:")
}

// yamlValue is a mapping value: an inline scalar, or the lines of a block
// (a "|" or ">" scalar, or a "- item" list).
type yamlValue struct {
	inline string
	block  []string
}

// yamlMap reads the block mapping in ls, whose keys are indented more than
// parent.
func yamlMap(ls []string, parent int) map[string]yamlValue {
	out := map[string]yamlValue{}
	child := -1
	for j := 0; j < len(ls); j++ {
		if blank(ls[j]) {
			continue
		}
		ind := indent(ls[j])
		if ind <= parent {
			break
		}
		if child < 0 {
			child = ind
		}
		if ind != child {
			continue
		}
		k, rest, ok := yamlKey(ls[j], child)
		if !ok {
			continue
		}
		rest = stripComment(rest)
		v := yamlValue{inline: rest}
		if rest == "" || rest[0] == '|' || rest[0] == '>' {
			v.inline = ""
			for j+1 < len(ls) && (blank(ls[j+1]) || indent(ls[j+1]) > child ||
				(rest == "" && indent(ls[j+1]) == child && strings.HasPrefix(strings.TrimSpace(ls[j+1]), "- "))) {
				j++
				v.block = append(v.block, strings.TrimSpace(ls[j]))
			}
		}
		out[k] = v
	}
	return out
}

// yamlKey matches "key: rest" at exactly the given indentation (a "- "
// list marker counts as indentation).
func yamlKey(l string, at int) (key, rest string, ok bool) {
	if indent(l) > at || len(l) <= at {
		return "", "", false
	}
	pre := l[:at]
	if strings.TrimSpace(pre) != "" && strings.TrimSpace(pre) != "-" {
		return "", "", false
	}
	key, rest, ok = strings.Cut(l[at:], ":")
	if !ok || key == "" || strings.ContainsAny(key, " \t\"'{}[]") {
		return "", "", false
	}
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return "", "", false // "key:value" is a plain scalar, not a mapping
	}
	return key, strings.TrimSpace(rest), true
}

// stripComment removes a trailing " # comment" from a plain scalar.
func stripComment(s string) string {
	if i := strings.Index(s, " #"); i >= 0 && !strings.ContainsAny(s[:i], `"'`) {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// scalar returns an inline value without quotes.
func scalar(v yamlValue) string {
	return unquote(v.inline)
}

// listItems splits a value into items: a block list, a block scalar with
// one item per line, a flow list, or a comma-separated scalar.
func listItems(v yamlValue) []string {
	var raw []string
	if v.inline != "" {
		s := v.inline
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			s = s[1 : len(s)-1]
		}
		raw = strings.Split(s, ",")
	}
	for _, l := range v.block {
		l = strings.TrimSpace(strings.TrimPrefix(l, "- "))
		if strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "name=") {
			raw = append(raw, l) // metadata-action keeps "name=x,enable=y" together
			continue
		}
		raw = append(raw, strings.Split(l, ",")...)
	}
	var out []string
	for _, r := range raw {
		if r = unquote(stripComment(r)); r != "" {
			out = append(out, r)
		}
	}
	return out
}

func blank(l string) bool { return strings.TrimSpace(l) == "" }

// indent counts leading spaces. YAML forbids tabs for indentation.
func indent(l string) int {
	return len(l) - len(strings.TrimLeft(l, " "))
}
