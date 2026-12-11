package report

// Kingfisher rule ids. The scan package strips "betterleaks." from them, so
// the 214 ids betterleaks shares with gitleaks (aws-access-token, github-pat,
// gitlab-pat, gcp-api-key, private-key, ...) already hit every gitleaks-keyed
// table. Private keys need nothing here: betterleaks' private-key keeps that
// id after the strip, and no kingfisher.* or veles.* rule of the pinned
// v2.22.0 bundle matches a PEM block. This file adds the ids with no gitleaks
// twin that name a format the tables treat as live under another scanner's id.

// kfLiveRules are live formats by construction, like their twins in
// liveRules. gcp-gemini-api is TruffleHog's GoogleGeminiAPIKey. The other
// betterleaks-only GitHub, GitLab and AWS key ids carry fixed prefixes that
// reStrongValue already matches.
var kfLiveRules = []string{"gcp-gemini-api"}

// init folds the Kingfisher ids into liveRules, which another package owns
// (fp.go): package variables are set before any init runs.
func init() {
	for _, r := range kfLiveRules {
		liveRules[r] = true
	}
}
