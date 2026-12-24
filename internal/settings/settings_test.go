package settings

import (
	"flag"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func env(pairs ...string) Lookup {
	m := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		m[pairs[i]] = pairs[i+1]
	}
	return func(name string) string { return m[name] }
}

func newSet(t *testing.T, lookup Lookup, layers ...Layer) (*flag.FlagSet, *Set) {
	t.Helper()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs, New(fs, lookup, layers...)
}

var serverSpec = Spec{Key: "t.server", Flag: "server", Env: "REDDINGTON_T_SERVER", FileKey: "server", Default: "http://d", Help: "the server"}

func TestPrecedenceFlagEnvFileDefault(t *testing.T) {
	file := Layer{Name: "local", Get: func(key string) string {
		if key == "server" {
			return "http://file"
		}
		return ""
	}}
	cases := []struct {
		name string
		args []string
		env  Lookup
		want string
		src  string
	}{
		{"flag wins", []string{"--server", "http://flag"}, env("REDDINGTON_T_SERVER", "http://env"), "http://flag", "flag"},
		{"env beats file", nil, env("REDDINGTON_T_SERVER", "http://env"), "http://env", "env REDDINGTON_T_SERVER"},
		{"file beats default", nil, env(), "http://file", "local"},
		{"empty env is unset", nil, env("REDDINGTON_T_SERVER", ""), "http://file", "local"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, set := newSet(t, c.env, file)
			got := set.String(serverSpec)
			if err := set.Parse(c.args); err != nil {
				t.Fatal(err)
			}
			if *got != c.want || set.Source(serverSpec.Key) != c.src {
				t.Fatalf("got %q from %q, want %q from %q", *got, set.Source(serverSpec.Key), c.want, c.src)
			}
		})
	}
	_, set := newSet(t, env())
	got := set.String(serverSpec)
	if err := set.Parse(nil); err != nil || *got != "http://d" || set.Source(serverSpec.Key) != "default" {
		t.Fatalf("default: %q %v from %q", *got, err, set.Source(serverSpec.Key))
	}
}

func TestEnvAliasAndPrimary(t *testing.T) {
	spec := Spec{Key: "t.key", Flag: "key", Env: "REDDINGTON_T_KEY", EnvAliases: []string{"OLD_T_KEY"}}
	_, set := newSet(t, env("OLD_T_KEY", "legacy"))
	got := set.String(spec)
	if err := set.Parse(nil); err != nil || *got != "legacy" || set.Source("t.key") != "env OLD_T_KEY" {
		t.Fatalf("alias: %q %v from %q", *got, err, set.Source("t.key"))
	}
	_, set = newSet(t, env("OLD_T_KEY", "legacy", "REDDINGTON_T_KEY", "new"))
	got = set.String(spec)
	if err := set.Parse(nil); err != nil || *got != "new" {
		t.Fatalf("primary must win over the alias: %q %v", *got, err)
	}
	if v := FromEnv(env("OLD_T_KEY", "legacy"), spec); v != "legacy" {
		t.Fatalf("FromEnv = %q", v)
	}
}

func TestTypedValuesAndErrorsNameTheSetting(t *testing.T) {
	intSpec := Spec{Key: "t.jobs", Kind: KindInt, Flag: "jobs", Env: "REDDINGTON_T_JOBS", Default: "2"}
	durSpec := Spec{Key: "t.every", Kind: KindDuration, Flag: "every", Env: "REDDINGTON_T_EVERY", Default: "3s"}
	boolSpec := Spec{Key: "t.once", Kind: KindBool, Flag: "once", Env: "REDDINGTON_T_ONCE"}
	_, set := newSet(t, env("REDDINGTON_T_JOBS", "4", "REDDINGTON_T_EVERY", "250ms", "REDDINGTON_T_ONCE", "true"))
	jobs, every, once := set.Int(intSpec), set.Duration(durSpec), set.Bool(boolSpec)
	if err := set.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if *jobs != 4 || *every != 250*time.Millisecond || !*once {
		t.Fatalf("got %d %v %v", *jobs, *every, *once)
	}
	_, set = newSet(t, env("REDDINGTON_T_JOBS", "many"))
	set.Int(intSpec)
	err := set.Parse(nil)
	if err == nil || !strings.Contains(err.Error(), `"t.jobs"`) || !strings.Contains(err.Error(), "REDDINGTON_T_JOBS") {
		t.Fatalf("error %v must name the setting and its env var", err)
	}
	_, set = newSet(t, env("REDDINGTON_T_EVERY", "soon"))
	set.Duration(durSpec)
	if err := set.Parse(nil); err == nil || !strings.Contains(err.Error(), `"t.every"`) {
		t.Fatalf("error %v must name the setting", err)
	}
	_, set = newSet(t, env())
	set.Int(intSpec)
	if err := set.Parse([]string{"--jobs", "x"}); err == nil {
		t.Fatal("a bad flag value must fail")
	}
}

func TestListSettingKeepsOrderAndSplitsEnv(t *testing.T) {
	spec := Spec{Key: "t.dirs", Kind: KindList, Flag: "dir", Env: "REDDINGTON_T_DIRS"}
	_, set := newSet(t, env("REDDINGTON_T_DIRS", "a"+string(os.PathListSeparator)+"b"))
	got := set.List(spec)
	if err := set.Parse(nil); err != nil || strings.Join(*got, ",") != "a,b" {
		t.Fatalf("env list = %v, %v", *got, err)
	}
	_, set = newSet(t, env("REDDINGTON_T_DIRS", "ignored"))
	got = set.List(spec)
	if err := set.Parse([]string{"--dir", "x", "--dir", "y"}); err != nil || strings.Join(*got, ",") != "x,y" {
		t.Fatalf("flag list = %v, %v", *got, err)
	}
}

func TestFlagOnlyIgnoresEnvAndEnvOnlyHasNoFlag(t *testing.T) {
	optIn := Spec{Key: "t.real", Kind: KindBool, Flag: "real", FlagOnly: "an opt-in must be given on the command line"}
	_, set := newSet(t, env("REDDINGTON_T_REAL", "true"))
	real := set.Bool(optIn)
	if err := set.Parse(nil); err != nil || *real {
		t.Fatalf("a flag-only setting must ignore the environment: %v %v", *real, err)
	}
	seed := Spec{Key: "t.seed", Env: "REDDINGTON_T_SEED", Secret: true}
	fs, set := newSet(t, env("REDDINGTON_T_SEED", "c2VjcmV0"))
	got := set.String(seed)
	if err := set.Parse(nil); err != nil || *got != "c2VjcmV0" {
		t.Fatalf("env-only: %q %v", *got, err)
	}
	if fs.Lookup("seed") != nil || fs.Lookup("t.seed") != nil {
		t.Fatal("an env-only setting must not appear as a flag")
	}
}

func TestSecretsAreRedactedEverywhere(t *testing.T) {
	spec := Spec{Key: "t.token", Flag: "token", Env: "REDDINGTON_T_TOKEN", Secret: true}
	fs, set := newSet(t, env("REDDINGTON_T_TOKEN", "hunter2"))
	got := set.String(spec)
	var usage strings.Builder
	fs.SetOutput(&usage)
	fs.PrintDefaults()
	if strings.Contains(usage.String(), "hunter2") {
		t.Fatalf("help leaks a secret default: %q", usage.String())
	}
	if err := set.Parse(nil); err != nil || *got != "hunter2" {
		t.Fatalf("secret from env: %q %v", *got, err)
	}
	dump := set.Dump()
	if strings.Contains(dump, "hunter2") || !strings.Contains(dump, RedactedMark) {
		t.Fatalf("Dump must redact: %q", dump)
	}
	if set.Source(spec.Key) != "env REDDINGTON_T_TOKEN" {
		t.Fatalf("source = %q", set.Source(spec.Key))
	}
}

func TestSecretParseErrorsDoNotEchoTheValue(t *testing.T) {
	spec := Spec{Key: "t.secretnum", Kind: KindInt, Flag: "secretnum", Env: "REDDINGTON_T_SECRETNUM", Secret: true}
	_, set := newSet(t, env("REDDINGTON_T_SECRETNUM", "hunter2"))
	set.Int(spec)
	err := set.Parse(nil)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error %v must exist and must not echo the secret", err)
	}
}

func TestCatalogIsConsistent(t *testing.T) {
	seenKey, envUsers := map[string]string{}, map[string][]Spec{}
	for _, sp := range Catalog() {
		if sp.Key == "" || seenKey[sp.Key] != "" {
			t.Errorf("key %q is empty or declared twice", sp.Key)
		}
		seenKey[sp.Key] = sp.Command
		if sp.Help == "" {
			t.Errorf("%s has no help text", sp.Key)
		}
		for _, name := range append([]string{sp.Env}, sp.EnvAliases...) {
			if name == "" {
				continue
			}
			if strings.HasPrefix(name, "REDDINGTON_ASSET_") {
				t.Errorf("%s: %s is in the family a manifest may name", sp.Key, name)
			}
			envUsers[name] = append(envUsers[name], sp)
		}
		if sp.Env != "" && (!strings.HasPrefix(sp.Env, "REDDINGTON_") || sp.Env != strings.ToUpper(sp.Env)) {
			t.Errorf("%s: env %q is not an upper case REDDINGTON_ name", sp.Key, sp.Env)
		}
		if sp.Secret && (sp.Default != "" || sp.Flag != "" && sp.Kind != KindString) {
			t.Errorf("%s: a secret has no default and is a string", sp.Key)
		}
		if sp.FlagOnly != "" && (sp.Env != "" || sp.Flag == "") {
			t.Errorf("%s: a flag-only setting has a flag and no env", sp.Key)
		}
		if sp.Flag == "" && sp.Env == "" && sp.FileKey == "" {
			t.Errorf("%s can be set nowhere", sp.Key)
		}
	}
	for name, users := range envUsers {
		sharing := 0
		for _, sp := range users {
			if sp.SharesEnv {
				sharing++
			}
		}
		if len(users) > 1 && sharing < len(users)-1 {
			t.Errorf("env %s is used by %d settings but only %d say they share it", name, len(users), sharing)
		}
	}
}
