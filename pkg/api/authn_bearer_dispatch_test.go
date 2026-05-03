//go:build mgmt

package api_test

import (
	"strings"
	"testing"

	. "github.com/smartystreets/goconvey/convey"
	"gopkg.in/resty.v1"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	authutils "zotregistry.dev/zot/v2/pkg/test/auth"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	tlsutils "zotregistry.dev/zot/v2/pkg/test/tls"
)

func makeBearerAuthCert(t *testing.T) string {
	t.Helper()

	tempDir := t.TempDir()
	caCert, caKey, err := tlsutils.GenerateCACert()
	if err != nil {
		t.Fatal(err)
	}

	serverCertPath := tempDir + "/server.cert"
	serverKeyPath := tempDir + "/server.key"
	err = tlsutils.GenerateServerCertToFile(caCert, caKey, serverCertPath, serverKeyPath,
		&tlsutils.CertificateOptions{Hostname: "localhost"})
	if err != nil {
		t.Fatal(err)
	}

	return serverCertPath
}

func TestAuthHandlerWithBearerInitializesRegularAuthHandlers(t *testing.T) {
	Convey("AuthHandler initializes OpenID relying parties when bearer auth is enabled", t, func() {
		mockOIDCServer, err := authutils.MockOIDCRun()
		So(err, ShouldBeNil)

		defer func() {
			err := mockOIDCServer.Shutdown()
			So(err, ShouldBeNil)
		}()

		mockOIDCConfig := mockOIDCServer.Config()
		conf := config.New()
		conf.HTTP.Auth = &config.AuthConfig{
			Bearer: &config.BearerConfig{
				Cert:    makeBearerAuthCert(t),
				Realm:   "test-realm",
				Service: "test-service",
			},
			OpenID: &config.OpenIDConfig{
				Providers: map[string]config.OpenIDProviderConfig{
					"oidc": {
						ClientID:     mockOIDCConfig.ClientID,
						ClientSecret: mockOIDCConfig.ClientSecret,
						Issuer:       mockOIDCConfig.Issuer,
						Scopes:       []string{"openid", "email"},
					},
				},
			},
		}

		ctlr := api.NewController(conf)
		So(func() { api.AuthHandler(ctlr) }, ShouldNotPanic)
		So(ctlr.RelyingParties, ShouldContainKey, "oidc")
	})
}

func TestAuthHandlerDispatchesBearerAndRegularAuth(t *testing.T) {
	Convey("AuthHandler routes Docker registry requests to bearer and UI requests to regular auth", t, func() {
		port := test.GetFreePort()
		baseURL := test.GetBaseURL(port)
		username, _ := test.GenerateRandomString()
		password, _ := test.GenerateRandomString()
		htpasswdPath := test.MakeHtpasswdFileFromString(t, test.GetBcryptCredString(username, password))

		conf := config.New()
		conf.HTTP.Port = port
		conf.HTTP.Auth = &config.AuthConfig{
			HTPasswd: config.AuthHTPasswd{
				Path: htpasswdPath,
			},
			Bearer: &config.BearerConfig{
				Cert:    makeBearerAuthCert(t),
				Realm:   "test-realm",
				Service: "test-service",
			},
		}
		conf.Storage.RootDirectory = t.TempDir()

		ctlr := api.NewController(conf)
		cm := test.NewControllerManager(ctlr)
		cm.StartAndWait(port)

		defer cm.StopServer()

		resp, err := resty.R().Get(baseURL + constants.RoutePrefix + "/")
		So(err, ShouldBeNil)
		So(resp, ShouldNotBeNil)
		So(resp.StatusCode(), ShouldEqual, 401)
		So(strings.HasPrefix(resp.Header().Get("WWW-Authenticate"), "Bearer "), ShouldBeTrue)

		client := resty.New()
		resp, err = client.R().
			SetHeader(constants.SessionClientHeaderName, constants.SessionClientHeaderValue).
			SetBasicAuth(username, password).
			Get(baseURL + constants.RoutePrefix + "/")
		So(err, ShouldBeNil)
		So(resp, ShouldNotBeNil)
		So(resp.StatusCode(), ShouldEqual, 200)

		client.SetCookies(resp.Cookies())

		resp, err = client.R().
			SetHeader(constants.SessionClientHeaderName, constants.SessionClientHeaderValue).
			Get(baseURL + constants.RoutePrefix + "/")
		So(err, ShouldBeNil)
		So(resp, ShouldNotBeNil)
		So(resp.StatusCode(), ShouldEqual, 200)
	})
}
