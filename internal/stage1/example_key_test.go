package stage1

import "testing"

func TestIsExampleKeyLine(t *testing.T) {
	published := "AKIA" + "IOSFODNN7EXAMPLE"
	real := "AKIA" + "QZ5X6W7V8U9T0S1R"
	for name, c := range map[string]struct {
		line string
		want bool
	}{
		"published example":          {`const key = "` + published + `"`, true},
		"real key":                   {`const key = "` + real + `"`, false},
		"example and real same line": {published + " " + real, false},
		"word example only":          {`// EXAMPLE key: ` + real, false},
		"no key":                     {`const x = 1`, false},

		// another value on the line keeps the finding
		"short quoted password":   {`db_password = "hunter2x"  # ` + published, false},
		"short unquoted password": {`PASSWORD=swordfish # ` + published, false},
		"password with spaces":    {`password: "my pass word" # ` + published, false},
		"password argument":       {`login('admin', 'letmein!') // ` + published, false},
		"joined assignments":      {`PW=hunter2x;ID=` + published, false},

		// names, keywords and prose around an example key are not values
		"env assignment": {`export AWS_ID=` + published, true},
		"quoted name":    {`  "accessKeyId": "` + published + `",`, true},
		"prose":          {`Documentation uses ` + published + ` everywhere.`, true},
	} {
		if got := isExampleKeyLine(c.line); got != c.want {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}
