//go:build e2e

package backendtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"regexp"
	"time"

	"github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/kgateway-dev/kgateway/v2/pkg/utils/kubeutils/portforward"
	"github.com/kgateway-dev/kgateway/v2/test/envoyutils/admincli"
	"github.com/kgateway-dev/kgateway/v2/test/testutils"
)

func (s *tsuite) TestHybridTLS() {
	gw := metav1.ObjectMeta{Name: "hybrid-tls", Namespace: gatewayMeta.Namespace}
	assertions := s.TestInstallation.AssertionsT(s.T())
	assertions.EventuallyReadyReplicas(s.Ctx, gw, gomega.BeNumerically(">=", 1))

	// The listener and the shared echo backend use the same localhost certificate.
	var certs corev1.Secret
	cluster := s.TestInstallation.ClusterContext
	s.Require().NoError(cluster.Client.Get(s.Ctx, types.NamespacedName{Namespace: gw.Namespace, Name: "certs"}, &certs))
	roots := x509.NewCertPool()
	s.Require().True(roots.AppendCertsFromPEM(certs.Data["ca.crt"]))

	forward := func(port int) string {
		fwd, err := cluster.Cli.StartPortForward(s.Ctx,
			portforward.WithDeployment(gw.Name, gw.Namespace),
			portforward.WithRemotePort(port))
		s.Require().NoError(err)
		testutils.Cleanup(s.T(), func() {
			fwd.Close()
			fwd.WaitForStop()
		})
		return "https://" + fwd.Address()
	}
	mixed, hybridOnly := forward(8443), forward(8444)
	hybrid := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	classical := []tls.CurveID{tls.X25519}

	for _, tc := range []struct {
		name   string
		url    string
		curves []tls.CurveID
		want   tls.CurveID
	}{
		{"mixed listener with hybrid client", mixed + "/btp", hybrid, tls.X25519MLKEM768},
		{"mixed listener with classical client", mixed + "/bcp", classical, tls.X25519},
		{"hybrid-only listener with hybrid client", hybridOnly + "/classical", hybrid, tls.X25519MLKEM768},
		{"hybrid-only listener rejects classical client", hybridOnly + "/classical", classical, 0},
	} {
		s.Run(tc.name, func() {
			client := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					DisableKeepAlives: true,
					TLSClientConfig: &tls.Config{
						RootCAs:          roots,
						ServerName:       "localhost",
						MinVersion:       tls.VersionTLS13,
						CurvePreferences: tc.curves,
					},
				},
			}
			s.TestInstallation.AssertionsT(s.T()).Gomega.Eventually(func(g gomega.Gomega) {
				req, err := http.NewRequestWithContext(s.Ctx, http.MethodGet, tc.url, nil)
				g.Expect(err).NotTo(gomega.HaveOccurred())
				resp, err := client.Do(req)
				if resp != nil {
					defer resp.Body.Close()
				}
				if tc.want == 0 {
					g.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("tls: handshake failure")))
					return
				}
				g.Expect(err).NotTo(gomega.HaveOccurred())
				g.Expect(resp.StatusCode).To(gomega.Equal(http.StatusOK))
				g.Expect(resp.TLS.CurveID).To(gomega.Equal(tc.want))
			}).WithTimeout(30 * time.Second).WithPolling(time.Second).Should(gomega.Succeed())
		})
	}

	// Each Service has its own upstream connection pool. Force a classical control
	// because Envoy 1.40 can negotiate the hybrid group even without a curve list.
	assertions.AssertEnvoyAdminApi(s.Ctx, gw, func(ctx context.Context, admin *admincli.Client) {
		assertions.Gomega.Eventually(func(g gomega.Gomega) {
			out, err := admin.GetStats(ctx, map[string]string{"filter": `^cluster\..*\.ssl\.curves\.`})
			g.Expect(err).NotTo(gomega.HaveOccurred(), "can read upstream TLS counters")
			for service, curve := range map[string]string{
				"hybrid-btp":    "X25519MLKEM768",
				"hybrid-bcp":    "X25519MLKEM768",
				"classical-bcp": "X25519",
			} {
				stat := "cluster.kube_" + gw.Namespace + "_" + service + "_443.ssl.curves." + curve
				g.Expect(out).To(gomega.MatchRegexp("(?m)^"+regexp.QuoteMeta(stat)+": [1-9][0-9]*$"), "expected a handshake for %s", service)
			}
		}).WithTimeout(20 * time.Second).WithPolling(time.Second).Should(gomega.Succeed())
	})
}
