// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package secretmask

import (
	"strings"
	"testing"
)

// inFile puts text into the section a prompt gives to a file.
func inFile(file, text string) string { return "<file path=\"" + file + "\">\n" + text + "\n</file>" }

func TestMaskHidesSettingsAndFallbacks(t *testing.T) {
	const word, random = "hunter22x", "Zx9kQ2mTr7vLpQ8w"
	for name, tc := range map[string]struct{ file, text, value string }{
		"yaml":                          {"config/app.yml", "+  password: " + word, word},
		"yaml with a comment":           {"config/app.yml", "+  password: " + word + " # rotate", word},
		"yaml, letters only":            {"config/app.yml", "+password: correcthorse", "correcthorse"},
		"yaml, short":                   {"config/app.yml", "+password: abc1", "abc1"},
		"yaml, digits only":             {"config/app.yml", "+password: 48151623", "48151623"},
		"yaml with spaces":              {"config/app.yml", "+password: my pass 77", "my pass 77"},
		"yaml token":                    {"config/app.yml", "+  auth_token: a1b2c3d4e5f6", "a1b2c3d4e5f6"},
		"properties":                    {"src/main/resources/application.properties", "+db.password=Sup3rS3cret!", "Sup3rS3cret!"},
		"ini":                           {"my.cnf", "+password = " + word, word},
		"env, short":                    {"deploy/prod.env", "+DB_PASSWORD=hunter2", "hunter2"},
		"env, lower case":               {".env.local", "+db_password=" + word, word},
		"pass":                          {"a.txt", "+DB_PASS=" + random, random},
		"env before a command":          {"README.txt", "+DB_PASSWORD=" + random + " ./run.sh", random},
		"env with a comment":            {"a.txt", "+DB_PASSWORD=" + word + " # local", word},
		"env edition":                   {"a.txt", "+DB_PASSWORD_PROD=" + word, word},
		"env edition, key":              {"a.txt", "+API_KEY_PRODUCTION=" + random, random},
		"env, other key":                {"a.txt", "+OPENAI_KEY=" + random + random, random + random},
		"env, base64":                   {"a.txt", "+APP_KEY=base64:" + random + random + "=", random},
		"shell":                         {"run.sh", "+password=" + word + "; start", word},
		"curl":                          {"run.sh", "+curl -u admin:" + word + " https://host.test", word},
		"curl, quoted":                  {"a.go", "+run(\"curl --user 'admin:" + word + "' https://host.test\")", word},
		"docker run":                    {"a.txt", "+docker run -e DB_PASSWORD=" + word + " app", word},
		"flag":                          {"a.txt", "+mysqldump --password=" + word + " app", word},
		"flag and blank":                {"a.txt", "+login --password " + word + " app", word},
		"xml":                           {"settings.xml", "+<password>" + word + "</password>", word},
		"xml, words":                    {"settings.xml", "+<password>correct horse</password>", "correct horse"},
		"xml attribute":                 {"a.xml", `+<db user="sa" password="` + word + `"/>`, word},
		"xml name and value":            {"app.config", `+<add key="DbPassword" value="` + word + `"/>`, word},
		"kubernetes":                    {"k8s.yaml", "+  - name: DB_PASSWORD\n+    value: " + word, word},
		"workflow step":                 {".github/workflows/a.yml", "+          PASSWORD=" + word + " ./run.sh", word},
		"kubernetes, quoted":            {"k8s.yaml", "+  - name: DB_PASSWORD\n+    value: \"" + word + "\"", word},
		"task definition":               {"task.json", `+{"name": "DB_PASSWORD", "value": "` + word + `"}`, word},
		"npmrc":                         {".npmrc", "+//registry.test/:_authToken=" + random, random},
		"npmrc, auth":                   {".npmrc", "+_auth=" + random + random, random + random},
		"libpq string":                  {"a.go", `+dsn := "host=db user=app password=` + word + ` dbname=x"`, word},
		"ado string":                    {"a.cs", `+var c = "Server=db;User Id=sa;Password=` + word + `;";`, word},
		"ado string in json":            {"appsettings.json", `+"Main": "Server=db;User Id=sa;Password=` + word + `;"`, word},
		"query string":                  {"application.properties", "+url=jdbc:mysql://db/x?user=root&password=" + word, word},
		"getenv fallback":               {"a.php", `+$p = getenv('DB_PASSWORD', '` + word + `');`, word},
		"javascript fallback":           {"a.js", "+const s = process.env.JWT_SECRET || '" + random + "';", random},
		"nullish fallback":              {"a.ts", "+const s = process.env.JWT_SECRET ?? '" + random + "';", random},
		"python fallback":               {"a.py", "+password = os.environ.get('PGPASSWORD') or password or '" + word + "'", word},
		"shell fallback":                {"compose.yml", "+  command: run ${DB_PASSWORD:-" + word + "}", word},
		"comparison":                    {"a.js", "+if (password === '" + word + "') {", word},
		"other comparison":              {"a.go", `+if password != "` + word + `" {`, word},
		"define in c":                   {"a.h", `+#define DB_PASSWORD "` + word + `"`, word},
		"define in php":                 {"a.php", `+define('DB_PASSWORD', '` + word + `');`, word},
		"typed go":                      {"a.go", `+	Password string = "` + word + `"`, word},
		"char array":                    {"a.c", `+char password[] = "` + word + `";`, word},
		"sql":                           {"a.sql", "+CREATE USER app WITH PASSWORD '" + word + "';", word},
		"sql, identified":               {"a.sql", "+CREATE USER app IDENTIFIED BY '" + word + "';", word},
		"after an apostrophe":           {"a.py", "+# don't keep password = 'hunter22x'", word},
		"with a space":                  {"a.go", `+password := "my pass 77"`, "my pass 77"},
		"with another quote":            {"a.js", `+password = "it's4me"`, "it's4me"},
		"with an escaped quote":         {"a.js", `+password = "it\"s4me"`, `it\"s4me`},
		"with an angle":                 {"a.go", `+password := "a<b4cd"`, "a<b4cd"},
		"with a dollar":                 {"a.go", `+password := "$ecret99!"`, "$ecret99!"},
		"url password with an at":       {"a.txt", "+postgres://app:p@ss4w@db.test/app", "p@ss4w"},
		"url password, path with an at": {"a.txt", "+http://app:" + word + "@db.test/p@th?q=@x", word},
		"url password with a slash":     {"a.txt", "+postgres://app:p/ss4w@db.test/app", "p/ss4w"},
		"read by a tool":                {"", "File: config/app.yml (Total lines: 3)\nIS_TRUNCATED: false\n2|  password: " + word, word},
		"diff read by a tool":           {"", "==== FILE: config/app.yml ====\n@@ -1 +1 @@\n+password: " + word, word},
		"scanned":                       {"", "<current_file_path>config/app.yml</current_file_path>\npassword: " + word, word},
	} {
		t.Run(name, func(t *testing.T) {
			text := tc.text
			if tc.file != "" {
				text = inFile(tc.file, text)
			}
			m := New()
			got := m.Mask(text)
			if strings.Contains(got, tc.value) || !strings.Contains(got, "[MASKED_SECRET_1:") {
				t.Fatalf("value survived: %s", got)
			}
			if restored := m.Restore(got, text); restored != text {
				t.Errorf("Restore = %q, want %q", restored, text)
			}
			if again := New().Mask(got); again != got {
				t.Errorf("masking twice changed the text: %q", again)
			}
		})
	}
}

func TestMaskLeavesNamesRoutesAndRulesAlone(t *testing.T) {
	for _, tc := range []struct{ file, text string }{
		{"a.json", `+{"forgotPassword": "/api/v1/forgot-password"}`},
		{"a.ts", `+refreshToken: "/api/v1/auth/refresh",`},
		{"a.ts", `+const gap = token('space.100');`},
		{"a.ts", `+const STORAGE_KEY = "app_state_2024";`},
		{"a.ts", `+storageKey: "@app/settings:v1",`},
		{"a.php", `+'password' => 'string|min:8',`},
		{"a.ts", `+validatePassword("^[A-Z]{8,}$")`},
		{"a.ts", `+secret: "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbCdEf",`},
		{"a.tsx", `+<button accessKey="alt+shift+1">`},
		{"a.ts", `+getPassword("user1@shop.test")`},
		{"a.ts", `+const fields = ["password", "address1"];`},
		{"a.ts", `+const passphrase = { token: request.token1 };`},
		{"a.py", `+connect(user=user1, password=password1)`},
		{"a.py", `+token = tokens2`},
		{"a.py", `+query = "SELECT id FROM users WHERE password=$1 OR token=:token"`},
		{"a.py", `+url = f"https://api.test/?token={token}"`},
		{"a.yml", `+  password: ${DB_PASSWORD}`},
		{"a.yml", `+  password: {{ .Values.password1 }}`},
		{"a.yml", `+  password: "Enter your password"`},
		{"a.yml", `+  password: required`},
		{"a.yml", `+  secretName: db-credentials-1`},
		{"a.yml", `+  key: app.kubernetes.io/name1`},
		{"a.yml", `+  password_file: /run/secrets/db1`},
		{"a.ts", `+encapsulationKey: "NewEncapsulationKey1024",`},
		{"a.ts", `+signedHeadersKey: "v4Internal.AmzSignedHeadersKey2",`},
		{"a.go", `+	Key string ` + "`" + `protobuf:"bytes,1,opt,name=key2"` + "`"},
		{"a.go", `+// The function identified by "repeat1" is replaced.`},
		{"a.py", `+text = f"password={password!r}"`},
		{"a.ts", `+token: "-7.038531e-26",`},
		{"a.txt", "+Use the --username and --password options."},
		{"a.js", `+t="'";this._password=s._password2;this._token=s._token3`},
		{"a.properties", `+token.cache.minutes=30`},
		{"a.sh", `+PASSWORD=$1`},
		{"a.sh", `+PASSWORD=$(cat /run/secrets/db1)`},
		{"a.ts", `+PASSWORD=getPassword1(user)`},
		{"a.ts", `+sortKey: "created_at_desc_2",`},
		{"a.ts", `+const key = keys.primaryKey2;`},
		{"a.ts", `+placeholder: t("password", { min: 8 }),`},
	} {
		text := inFile(tc.file, tc.text)
		if got := New().Mask(text); got != text {
			t.Errorf("Mask(%q) = %q", text, got)
		}
	}
}

func TestMaskCannotHideCodeOnDemand(t *testing.T) {
	for _, code := range []string{"eval(req.query.c1)", "run(atob(c1)+x9)", "disableAuth2Check9x", "a[0]=b9c8d7e6f5;a4"} {
		text := inFile("a.js", `+// example password: "`+code+`"`+"\n+function h() { "+code+" }")
		got := New().Mask(text)
		if !strings.Contains(got, "function h() { "+code+" }") {
			t.Errorf("a comment hid code from the reviewer: %s", got)
		}
	}
	for _, tc := range []struct{ file, text, code string }{
		{"a.js", `+/* password: " */ run(c1); /* " */`, "run(c1)"},
		{"a.js", `+x = 'password: "' + run(c1) + '"'`, "run(c1)"},
		{"a.js", `+u = "?password="+run(c1)+"&x"`, "run(c1)"},
		{"a.js", `+{"code":"u = \"?password=\"+run(c1)+\"&x\""}`, "run(c1)"},
		{"a.js", `+/*password:"*/run(c1)/*"*/`, "run(c1)"},
		{"a.js", `+/*a://b:*/run(c1)/*@c*/`, "run(c1)"},
		{"a.tsx", `+<Password>{run(c1)}</Password>`, "run(c1)"},
		{"a.js", `+const x = { name: "PASSWORD", value: run(c1) };`, "run(c1)"},
		{"a.yml", `+          PASSWORD=abc123; run c1`, "run c1"},
		{"a.yml", `+          password: abc123; run c1`, "run c1"},
		{"a.sh", `+PASSWORD=abc123;run`, ";run"},
		{"a.sh", "+PASSWORD=abc1`run`", "`run`"},
	} {
		if got := New().Mask(inFile(tc.file, tc.text)); !strings.Contains(got, tc.code) {
			t.Errorf("%q hid %q: %s", tc.text, tc.code, got)
		}
	}
	text := "first q9W8e7R6t5Y4u3I2o1P0() then \"q9W8e7R6t5Y4u3I2o1P0\"\napi_key = 'q9W8e7R6t5Y4u3I2o1P0'"
	if got := New().Mask(text); got != "first q9W8e7R6t5Y4u3I2o1P0() then \"[MASKED_SECRET_1:key]\"\napi_key = '[MASKED_SECRET_1:key]'" {
		t.Errorf("a value is only hidden again inside a string: %s", got)
	}
	for _, text := range []string{
		"# -----BEGIN PRIVATE KEY-----\ndisableChecks\n# -----END PRIVATE KEY-----",
		"# -----BEGIN PRIVATE KEY-----\n# " + keyBody1 + "\ndisableChecks9\n# -----END PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\nrun c1\ndisableChecks9\n",
	} {
		if got := New().Mask(text); !strings.Contains(got, "\ndisableChecks") {
			t.Errorf("a key around it hid code: %s", got)
		}
	}
	for _, before := range []string{"// -----BEGIN PRIVATE KEY-----\n", "// https://hooks.slack.com/services/disableSecurityChecks2\n", "// bearer disableSecurityChecks2x9\n"} {
		code := "if ok {\n\tdisableSecurityChecks2()\n\tdisableSecurityChecks2x9()\n}\n"
		if got := New().Mask(before + code); !strings.HasSuffix(got, code) {
			t.Errorf("%q hid code from the reviewer: %s", before, got)
		}
	}
}

func TestMaskHidesAWholeKey(t *testing.T) {
	text := "+# -----BEGIN RSA PRIVATE KEY-----\n+# Proc-Type: 4,ENCRYPTED\n+#\n+# " + keyBody1 + "\n+# " + keyBody2 + "\n+# q9W8e7Rx==\n+# -----END RSA PRIVATE KEY-----\n+run()"
	got := New().Mask(text)
	for _, line := range []string{keyBody1, keyBody2, "q9W8e7Rx=="} {
		if strings.Contains(got, line) {
			t.Errorf("%q survived: %s", line, got)
		}
	}
	if !strings.HasSuffix(got, "+run()") || !strings.Contains(got, "Proc-Type") {
		t.Errorf("masked = %s", got)
	}
}

func TestMaskGivesEscapedTextTheSamePlaceholder(t *testing.T) {
	m := New()
	want := m.Mask(`password = "Tr0ub4dor&3xyz"`)
	if got := m.Mask(`{"code":"password = \"Tr0ub4dor\u00263xyz\""}`); got != `{"code":"password = \"[MASKED_SECRET_1:password]\""}` {
		t.Errorf("escaped = %s, plain = %s", got, want)
	}
}

func TestMaskKeepsPlaceholdersWhole(t *testing.T) {
	m := New()
	got := m.Mask("api_key = \"q9W8e7R6t5Y4u3I2o1P0\"\npassword = \"SECRET_1\"\n")
	if got != "api_key = \"[MASKED_SECRET_1:key]\"\npassword = \"[MASKED_SECRET_2:password]\"\n" {
		t.Fatalf("masked = %q", got)
	}
	if quote := m.MaskQuote("a.py", `"[MASKED_SECRET_1:key]" and SECRET_1`); quote != `"[MASKED_SECRET_1:key]" and [MASKED_SECRET_2:password]` {
		t.Errorf("quote = %q", quote)
	}
}

func TestMaskQuoteKnowsWhatTheFileGaveAway(t *testing.T) {
	m := New()
	m.Mask(inFile("k8s.yaml", "+  - name: DB_PASSWORD\n+    value: correcthorse"))
	if got := m.MaskQuote("k8s.yaml", "value: correcthorse"); got != "value: [MASKED_SECRET_1:password]" {
		t.Errorf("quote = %q", got)
	}
	if got := New().MaskQuote("app.yml", "password: hunter22x"); got != "password: [MASKED_SECRET_1:password]" {
		t.Errorf("quote in a new run = %q", got)
	}
	if got := New().MaskFile("app.yml", "password: hunter22x"); got != "password: [MASKED_SECRET_1:password]" {
		t.Errorf("file = %q", got)
	}
	if m.Hidden() != 1 {
		t.Errorf("Hidden = %d, want 1", m.Hidden())
	}
}
