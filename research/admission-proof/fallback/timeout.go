package fallback

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// The longest GHARP_TIMEOUT, in minutes: maxWait.
const maxTimeout = int(maxWait / 60e9)

var (
	envLine     = regexp.MustCompile(`^(?:env|"env"|'env')[ \t]*:(?:[ \t]+(.*))?$`)
	timeoutLine = regexp.MustCompile(`^(?:GHARP_TIMEOUT|"GHARP_TIMEOUT"|'GHARP_TIMEOUT')[ \t]*:(?:[ \t]+(.*))?$`)
	literal     = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,3}|"(?:0|[1-9][0-9]{0,3})"|'(?:0|[1-9][0-9]{0,3})')$`)

	errTimeout = errors.New("it is not a literal whole number of minutes from 0 to 1380 in a plain env block")
)

// parseTimeout finds GHARP_TIMEOUT in the workflow-level env of a workflow
// file. It is not a YAML parser: it reads one key of a top-level block mapping,
// the form workflows use, and reports any other way of writing that key as an
// error. A wrong guess only costs the default wait.
func parseTimeout(file []byte) (minutes int, set bool, err error) {
	var (
		inEnv, envSeen bool
		child, entry   = -1, false // indentation of env's keys; last line was ours
		flow           bool        // env is written on its own line
	)
	for _, line := range strings.Split(strings.TrimPrefix(string(file), "\ufeff"), "\n") {
		line = strings.TrimRight(line, " \t\r")
		text := strings.TrimLeft(line, " \t")
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		indent := len(line) - len(text)
		if indent == 0 {
			inEnv, flow, entry = false, false, false
			m := envLine.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if envSeen {
				return 0, false, errTimeout
			}
			envSeen, inEnv, child = true, true, -1
			if rest := strings.TrimSpace(m[1]); rest != "" && !strings.HasPrefix(rest, "#") {
				inEnv, flow = false, true
				if strings.Contains(rest, "GHARP_TIMEOUT") {
					return 0, false, errTimeout
				}
			}
			continue
		}
		if flow && strings.Contains(text, "GHARP_TIMEOUT") {
			return 0, false, errTimeout
		}
		if !inEnv {
			continue
		}
		if child < 0 {
			child = indent
		}
		if indent > child {
			// A value continued on the next line is not a literal.
			if entry {
				return 0, false, errTimeout
			}
			continue
		}
		entry = false
		m := timeoutLine.FindStringSubmatch(text)
		if m == nil {
			if strings.HasPrefix(text, "{") && strings.Contains(text, "GHARP_TIMEOUT") {
				return 0, false, errTimeout
			}
			continue
		}
		value, _, _ := strings.Cut(strings.ReplaceAll(m[1], "\t", " "), " #")
		value = strings.TrimSpace(value)
		if set || !literal.MatchString(value) {
			return 0, false, errTimeout
		}
		minutes, err = strconv.Atoi(strings.Trim(value, `"'`))
		if err != nil || minutes > maxTimeout {
			return 0, false, errTimeout
		}
		set, entry = true, true
	}
	return minutes, set, nil
}
