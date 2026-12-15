package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
	"github.com/hashicorp/terraform-plugin-sdk/v2/plugin"
)

var connectorHTTP = regexp.MustCompile(`\bconnector [A-Za-z0-9._:-]+: HTTP ([45][0-9]{2})\b`)

type cliConfig struct{ binary, proxy, cert, key, trust string }
type status struct {
	Name               string  `json:"name"`
	Revision           uint64  `json:"revision"`
	Candidate          *uint64 `json:"candidate_revision"`
	Active             *uint64 `json:"active_revision"`
	Enabled            bool    `json:"enabled"`
	Default            bool    `json:"default"`
	Present            *bool   `json:"present"`
	DeletedRevision    *uint64 `json:"deleted_revision"`
	PublishedCandidate *uint64 `json:"published_candidate_revision"`
	MatchesCandidate   *bool   `json:"matches_candidate"`
}

func Provider() *schema.Provider {
	p := &schema.Provider{Schema: map[string]*schema.Schema{
		"pathwardctl": {Type: schema.TypeString, Optional: true, DefaultFunc: schema.EnvDefaultFunc("PATHWARDCTL_BIN", "pathwardctl")},
		"proxy_addr":  {Type: schema.TypeString, Optional: true, DefaultFunc: schema.EnvDefaultFunc("PATHWARDCTL_PROXY_ADDR", "127.0.0.1:443")},
		"cert":        {Type: schema.TypeString, Optional: true, Sensitive: true, DefaultFunc: schema.EnvDefaultFunc("PATHWARDCTL_CERT", nil)},
		"key":         {Type: schema.TypeString, Optional: true, Sensitive: true, DefaultFunc: schema.EnvDefaultFunc("PATHWARDCTL_KEY", nil)},
		"trust":       {Type: schema.TypeString, Optional: true, Sensitive: true, DefaultFunc: schema.EnvDefaultFunc("PATHWARDCTL_TRUST", nil)},
	}, ResourcesMap: map[string]*schema.Resource{"pathwarden_sso_connector": connectorResource()}}
	p.ConfigureContextFunc = func(ctx context.Context, d *schema.ResourceData) (interface{}, diag.Diagnostics) {
		binary := d.Get("pathwardctl").(string)
		if binary == "" {
			return nil, diag.Errorf("pathwardctl must not be empty")
		}
		return &cliConfig{binary: binary, proxy: d.Get("proxy_addr").(string), cert: stringValue(d, "cert"), key: stringValue(d, "key"), trust: stringValue(d, "trust")}, nil
	}
	return p
}
func stringValue(d *schema.ResourceData, key string) string {
	v, ok := d.GetOk(key)
	if !ok {
		return ""
	}
	return v.(string)
}

func connectorResource() *schema.Resource {
	return &schema.Resource{
		CreateContext: connectorCreate, ReadContext: connectorRead, UpdateContext: connectorUpdate, DeleteContext: connectorDelete,
		Importer: &schema.ResourceImporter{StateContext: connectorImport}, CustomizeDiff: connectorDiff,
		Schema: map[string]*schema.Schema{
			"name":                        {Type: schema.TypeString, Required: true, ForceNew: true, ValidateFunc: validation.StringIsNotEmpty},
			"file_path":                   {Type: schema.TypeString, Required: true, Description: "Owner-controlled path to secret-free connector JSON; content is never stored in state."},
			"activate_candidate_revision": {Type: schema.TypeInt, Optional: true, ValidateFunc: validation.IntAtLeast(1)},
			"tested_by":                   {Type: schema.TypeString, Optional: true}, "make_default": {Type: schema.TypeBool, Optional: true, Default: false},
			"expected_pointer_revision": {Type: schema.TypeString, Optional: true},
			"revision":                  {Type: schema.TypeInt, Computed: true}, "candidate_revision": {Type: schema.TypeInt, Computed: true},
			"active_revision": {Type: schema.TypeInt, Computed: true}, "enabled": {Type: schema.TypeBool, Computed: true},
			"default": {Type: schema.TypeBool, Computed: true}, "present": {Type: schema.TypeBool, Computed: true},
			"published_candidate_revision": {Type: schema.TypeInt, Computed: true}, "matches_candidate": {Type: schema.TypeBool, Computed: true},
		},
	}
}

func cfg(m interface{}) (*cliConfig, error) {
	c, ok := m.(*cliConfig)
	if !ok || c == nil {
		return nil, errors.New("provider is not configured")
	}
	return c, nil
}
func invoke(ctx context.Context, c *cliConfig, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.binary, append([]string{"--proxy-addr", c.proxy}, args...)...)
	env := os.Environ()
	for k, v := range map[string]string{"PATHWARDCTL_CERT": c.cert, "PATHWARDCTL_KEY": c.key, "PATHWARDCTL_TRUST": c.trust} {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		op := "command"
		if len(args) > 1 {
			op = args[1]
		}
		exitCode := -1
		httpCode := ""
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
			stderr := exitErr.Stderr
			if len(stderr) > 8192 {
				stderr = stderr[:8192]
			}
			match := connectorHTTP.FindSubmatch(stderr)
			if len(match) == 2 {
				httpCode = ", http " + string(match[1])
			}
		}
		return nil, fmt.Errorf("pathwardctl %s failed (exit %d%s)", op, exitCode, httpCode)
	}
	return out, nil
}
func readStatus(ctx context.Context, c *cliConfig, name string, plan bool, file string) (status, error) {
	args := []string{"sso"}
	if plan {
		args = append(args, "plan", name, "--file", file)
	} else {
		args = append(args, "status", name)
	}
	raw, err := invoke(ctx, c, args...)
	if err != nil {
		return status{}, err
	}
	var s status
	if err := json.Unmarshal(raw, &s); err != nil {
		return status{}, errors.New("pathwardctl returned invalid status")
	}
	if s.Name == "" {
		s.Name = name
	}
	if s.Name != name {
		return status{}, errors.New("pathwardctl status name mismatch")
	}
	if s.Present == nil {
		return status{}, errors.New("pathwardctl status omitted present")
	}
	if *s.Present && s.Revision == 0 {
		return status{}, errors.New("pathwardctl status has invalid revision")
	}
	if plan && s.MatchesCandidate == nil {
		return status{}, errors.New("pathwardctl plan omitted matches_candidate")
	}
	return s, nil
}
func setStatus(d *schema.ResourceData, s status) error {
	d.SetId(s.Name)
	values := map[string]interface{}{
		"revision": s.Revision, "enabled": s.Enabled, "default": s.Default,
		"present": *s.Present, "candidate_revision": nil, "active_revision": nil,
		"published_candidate_revision": nil,
	}
	if s.Candidate != nil {
		values["candidate_revision"] = *s.Candidate
	}
	if s.Active != nil {
		values["active_revision"] = *s.Active
	}
	if s.PublishedCandidate != nil {
		values["published_candidate_revision"] = *s.PublishedCandidate
	}
	for k, v := range values {
		if err := d.Set(k, v); err != nil {
			return err
		}
	}
	return nil
}
func diagErr(err error) diag.Diagnostics {
	if err == nil {
		return nil
	}
	return diag.Diagnostics{diag.Diagnostic{Severity: diag.Error, Summary: err.Error()}}
}

func connectorCreate(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c, err := cfg(m)
	if err != nil {
		return diagErr(err)
	}
	name, file := d.Get("name").(string), d.Get("file_path").(string)
	s, err := readStatus(ctx, c, name, false, "")
	if err != nil {
		return diagErr(err)
	}
	if s.Present == nil || *s.Present {
		return diagErr(fmt.Errorf("connector %q already exists; import it instead of adopting or overwriting it", name))
	}
	if s.Candidate != nil {
		return diagErr(fmt.Errorf("connector %q has candidate revision %d; refuse blind overwrite", name, *s.Candidate))
	}
	if _, err = invoke(ctx, c, "sso", "draft", name, "--expected-revision", strconv.FormatUint(s.Revision, 10), "--file", file); err != nil {
		return diagErr(err)
	}
	s, err = readStatus(ctx, c, name, false, "")
	if err != nil {
		return diagErr(err)
	}
	d.SetId(name)
	if v, ok := d.GetOk("activate_candidate_revision"); ok {
		if err = activation(ctx, d, c, s, uint64(v.(int))); err != nil {
			return diagErr(err)
		}
	}
	return connectorRead(ctx, d, m)
}
func connectorRead(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c, err := cfg(m)
	if err != nil {
		return diagErr(err)
	}
	file := stringValue(d, "file_path")
	s, err := readStatus(ctx, c, d.Id(), file != "", file)
	if err != nil {
		return diagErr(err)
	}
	// Refresh may observe a new connector under the same name. Never replace
	// the state's ownership revision with that new head before a destroy.
	owned := d.Get("revision").(int)
	if !*s.Present || (owned > 0 && s.DeletedRevision != nil && *s.DeletedRevision >= uint64(owned)) {
		d.SetId("")
		return nil
	}
	if err := setStatus(d, s); err != nil {
		return diagErr(err)
	}
	if s.MatchesCandidate != nil {
		return diagErr(d.Set("matches_candidate", *s.MatchesCandidate))
	}
	return nil
}
func activation(ctx context.Context, d *schema.ResourceData, c *cliConfig, s status, pin uint64) error {
	if d.Get("tested_by").(string) == "" {
		return errors.New("tested_by is required when activating a candidate")
	}
	if s.Enabled && s.Candidate != nil && *s.Candidate == pin && s.PublishedCandidate != nil && *s.PublishedCandidate == pin {
		if d.Get("make_default").(bool) && !s.Default {
			return errors.New("candidate is already published; a new tested draft is required to change default")
		}
		return nil
	}
	if s.Candidate == nil || *s.Candidate != pin {
		return fmt.Errorf("activation pin %d does not match candidate revision", pin)
	}
	args := []string{"sso", "publish", d.Get("name").(string), "--expected-revision", strconv.FormatUint(s.Revision, 10), "--candidate-revision", strconv.FormatUint(pin, 10), "--tested-by", d.Get("tested_by").(string)}
	if d.Get("make_default").(bool) {
		args = append(args, "--make-default")
		if v, ok := d.GetOk("expected_pointer_revision"); ok {
			args = append(args, "--expected-pointer-revision", v.(string))
		}
	}
	_, err := invoke(ctx, c, args...)
	return err
}
func connectorUpdate(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c, err := cfg(m)
	if err != nil {
		return diagErr(err)
	}
	name := d.Get("name").(string)
	stateRevision := uint64(d.Get("revision").(int))
	file := d.Get("file_path").(string)
	s, err := readStatus(ctx, c, name, true, file)
	if err != nil {
		return diagErr(err)
	}
	if s.Revision != stateRevision {
		return diagErr(fmt.Errorf("connector revision changed from %d to %d; refresh and retry", stateRevision, s.Revision))
	}
	pin, activate := d.GetOk("activate_candidate_revision")
	if !*s.MatchesCandidate {
		if activate {
			return diagErr(errors.New("connector differs from the candidate; clear the activation pin, stage the draft and test its new revision"))
		}
		if _, err = invoke(ctx, c, "sso", "draft", name, "--expected-revision", strconv.FormatUint(stateRevision, 10), "--file", file); err != nil {
			return diagErr(err)
		}
	} else if activate {
		if err = activation(ctx, d, c, s, uint64(pin.(int))); err != nil {
			return diagErr(err)
		}
	}
	return connectorRead(ctx, d, m)
}
func connectorDelete(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c, err := cfg(m)
	if err != nil {
		return diagErr(err)
	}
	_, err = invoke(ctx, c, "sso", "delete", d.Id(), "--expected-revision", strconv.Itoa(d.Get("revision").(int)))
	if err == nil {
		d.SetId("")
	}
	return diagErr(err)
}
func connectorImport(ctx context.Context, d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {
	c, err := cfg(m)
	if err != nil {
		return nil, err
	}
	s, err := readStatus(ctx, c, d.Id(), false, "")
	if err != nil {
		return nil, err
	}
	if s.Present == nil || !*s.Present {
		return nil, fmt.Errorf("connector %q not found", d.Id())
	}
	if err := d.Set("name", d.Id()); err != nil {
		return nil, err
	}
	if err := setStatus(d, s); err != nil {
		return nil, err
	}
	return []*schema.ResourceData{d}, nil
}
func connectorDiff(_ context.Context, d *schema.ResourceDiff, _ interface{}) error {
	if _, ok := d.GetOk("activate_candidate_revision"); ok && d.Get("tested_by").(string) == "" {
		return errors.New("tested_by is required when activating a candidate")
	}
	if d.Id() == "" {
		return nil
	}
	// Read stores the observed match. Plan the value reconciliation actually
	// produces, rather than a synthetic fingerprint that flips after apply.
	if err := d.SetNew("matches_candidate", true); err != nil {
		return err
	}
	if _, requested := d.GetOk("activate_candidate_revision"); requested {
		return d.SetNew("enabled", true)
	}
	return nil
}
func main() {
	plugin.Serve(&plugin.ServeOpts{ProviderFunc: func() *schema.Provider { return Provider() }})
}
