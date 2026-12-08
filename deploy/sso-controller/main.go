package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/clientcmd"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	metrics "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

const finalizer = "sso.pathwarden.dev/finalizer"

var gvk = schema.GroupVersionKind{Group: "sso.pathwarden.dev", Version: "v1alpha1", Kind: "SSOConnector"}

type reconciler struct {
	client.Client
	namespace, binary string
}

type projection struct {
	Name      string `json:"name"`
	Revision  *int64 `json:"revision"`
	Present   *bool  `json:"present"`
	Candidate int64  `json:"candidate_revision"`
	Active    int64  `json:"active_revision"`
	Published int64  `json:"published_candidate_revision"`
	Deleted   int64  `json:"deleted_revision"`
	Enabled   bool   `json:"enabled"`
	Matches   *bool  `json:"matches_candidate"`
}

// Never expose child stdout/stderr in conditions or logs. Only accept the new protocol.
func (r *reconciler) run(ctx context.Context, op, name string, args ...string) (projection, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.binary, append([]string{"sso", op, name}, args...)...)
	b, err := cmd.Output()
	var p projection
	if err != nil || json.Unmarshal(b, &p) != nil || p.Name != name || p.Revision == nil || p.Present == nil || *p.Revision < 0 {
		return p, errors.New("management operation rejected or unavailable")
	}
	return p, nil
}

func number(o *unstructured.Unstructured, fields ...string) int64 {
	n, _, _ := unstructured.NestedInt64(o.Object, fields...)
	return n
}

func (r *reconciler) condition(ctx context.Context, o *unstructured.Unstructured, p *projection, ready bool, reason string) (ctrl.Result, error) {
	next := o.DeepCopy()
	status, _, _ := unstructured.NestedMap(next.Object, "status")
	if status == nil {
		status = map[string]any{}
	}
	status["observedGeneration"] = o.GetGeneration()
	if p != nil {
		status["revision"] = *p.Revision
		status["candidateRevision"] = p.Candidate
		status["activeRevision"] = p.Active
	}
	state := "False"
	if ready {
		state = "True"
	}
	transition := metav1.Now().UTC().Format(time.RFC3339)
	if conditions, ok := status["conditions"].([]any); ok && len(conditions) == 1 {
		if prev, ok := conditions[0].(map[string]any); ok && prev["status"] == state {
			if t, ok := prev["lastTransitionTime"].(string); ok {
				transition = t
			}
		}
	}
	status["conditions"] = []any{map[string]any{"type": "Ready", "status": state, "reason": reason, "message": reason, "observedGeneration": o.GetGeneration(), "lastTransitionTime": transition}}
	if !reflect.DeepEqual(o.Object["status"], status) {
		next.Object["status"] = status
		if err := r.Status().Update(ctx, next); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
}

func (r *reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if req.Namespace != r.namespace {
		return ctrl.Result{}, nil
	}
	o := &unstructured.Unstructured{}
	o.SetGroupVersionKind(gvk)
	if err := r.Get(ctx, req.NamespacedName, o); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// Kubernetes DNS names cannot contain '_'. Escaping namespace hyphens makes the
	// first hyphen an unambiguous separator, including for namespaces like prod-us.
	name := strings.ReplaceAll(req.Namespace, "-", "_") + "-" + req.Name
	owned := number(o, "status", "revision")
	block := func(reason string) (ctrl.Result, error) { return r.condition(ctx, o, nil, false, reason) }
	if !o.GetDeletionTimestamp().IsZero() {
		if !controllerutil.ContainsFinalizer(o, finalizer) {
			return ctrl.Result{}, nil
		}
		retain, _, _ := unstructured.NestedBool(o.Object, "spec", "retainOnDelete")
		if owned != 0 && !retain {
			p, err := r.run(ctx, "status", name)
			if err != nil {
				return block("DeleteBlocked")
			}
			if *p.Present {
				if *p.Revision != owned || p.Deleted >= owned {
					return block("DeleteConflict")
				}
				if _, err = r.run(ctx, "delete", name, "--expected-revision", strconv.FormatInt(owned, 10)); err != nil {
					return block("DeleteBlocked")
				}
			}
		}
		controllerutil.RemoveFinalizer(o, finalizer)
		return ctrl.Result{}, r.Update(ctx, o)
	}
	if controllerutil.AddFinalizer(o, finalizer) {
		return ctrl.Result{}, r.Update(ctx, o)
	}
	doc, found, err := unstructured.NestedMap(o.Object, "spec", "resource")
	if !found || err != nil || len(name) > 128 {
		return block("InvalidSpec")
	}
	doc["schema_version"], doc["revision"], doc["name"] = 1, 0, name
	f, err := os.CreateTemp("", "connector-*.json")
	if err != nil {
		return ctrl.Result{}, err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(doc)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return ctrl.Result{}, errors.New("cannot write connector intent")
	}
	p, err := r.run(ctx, "plan", name, "--file", f.Name())
	if err != nil || p.Matches == nil {
		return block("PlanRejected")
	}
	importRev := number(o, "spec", "importRevision")
	if *p.Present && (owned == 0 || p.Deleted >= owned) {
		if importRev != *p.Revision || !*p.Matches {
			return block("ImportRequired")
		}
	} else if !*p.Present && (owned != 0 || importRev != 0) {
		return block("ConnectorRetired")
	}
	if !*p.Matches {
		p, err = r.run(ctx, "draft", name, "--expected-revision", strconv.FormatInt(*p.Revision, 10), "--file", f.Name())
		if err != nil {
			return block("StageBlocked")
		}
		// Persist acquisition before attempting another mutation. If this update
		// is lost, a pre-existing connector requires exact reviewed import.
		return r.condition(ctx, o, &p, true, "Staged")
	}
	pin := number(o, "spec", "candidateRevision")
	tester, _, _ := unstructured.NestedString(o.Object, "spec", "testedBy")
	if pin == 0 && tester == "" {
		return r.condition(ctx, o, &p, true, "Staged")
	}
	if pin != p.Candidate || pin == 0 || tester == "" {
		return r.condition(ctx, o, &p, false, "CandidateChanged")
	}
	if !p.Enabled || p.Published != pin {
		next, err := r.run(ctx, "publish", name, "--expected-revision", strconv.FormatInt(*p.Revision, 10), "--candidate-revision", strconv.FormatInt(pin, 10), "--tested-by", tester)
		if err != nil {
			return r.condition(ctx, o, &p, false, "PublishBlocked")
		}
		p = next
	}
	return r.condition(ctx, o, &p, true, "Published")
}

func main() {
	ns := os.Getenv("WATCH_NAMESPACE")
	if ns == "" {
		log.Fatal("WATCH_NAMESPACE required")
	}
	bin := os.Getenv("PATHWARDCTL")
	if bin == "" {
		bin = "pathwardctl"
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", os.Getenv("KUBECONFIG"))
	if err != nil {
		log.Fatal("cannot load Kubernetes credentials")
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{Cache: cache.Options{DefaultNamespaces: map[string]cache.Config{ns: {}}}, Metrics: metrics.Options{BindAddress: "0"}})
	if err != nil {
		log.Fatal(err)
	}
	o := &unstructured.Unstructured{}
	o.SetGroupVersionKind(gvk)
	if err = ctrl.NewControllerManagedBy(mgr).For(o).Complete(&reconciler{Client: mgr.GetClient(), namespace: ns, binary: bin}); err != nil {
		log.Fatal(fmt.Errorf("watch SSOConnector: %w", err))
	}
	if err = mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		log.Fatal(err)
	}
}
