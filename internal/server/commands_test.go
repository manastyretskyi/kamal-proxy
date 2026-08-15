package server

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommandHandler_DeployRejectsInvalidServiceOptions(t *testing.T) {
	handler := NewCommandHandler(testRouter(t))

	var result bool
	err := handler.Deploy(DeployArgs{
		ServiceOptions: ServiceOptions{TLSEnabled: true},
	}, &result)

	require.ErrorContains(t, err, "host must be set when using TLS")
	require.ErrorIs(t, err, ErrServiceOptionsInvalid)
}

func TestCommandHandler_DeployAcceptsHostlessServiceWithCustomTLSCertificate(t *testing.T) {
	handler := NewCommandHandler(testRouter(t))
	_, target := testBackend(t, "first", http.StatusOK)
	certPath, keyPath := prepareTestCertificateFiles(t)

	var result bool
	err := handler.Deploy(DeployArgs{
		Service:           "service1",
		TargetURLs:        []string{target},
		DeploymentOptions: defaultDeploymentOptions,
		ServiceOptions:    ServiceOptions{TLSEnabled: true, TLSCertificatePath: certPath, TLSPrivateKeyPath: keyPath},
		TargetOptions:     defaultTargetOptions,
	}, &result)

	require.NoError(t, err)
}

func TestCommandHandler_DeployRejectsHostlessServiceWithIncompleteTLSCertificatePair(t *testing.T) {
	handler := NewCommandHandler(testRouter(t))
	certPath, _ := prepareTestCertificateFiles(t)

	var result bool
	err := handler.Deploy(DeployArgs{
		ServiceOptions: ServiceOptions{TLSEnabled: true, TLSCertificatePath: certPath},
	}, &result)

	require.ErrorContains(t, err, "custom TLS certificate path and private key path must be set together")
	require.ErrorIs(t, err, ErrServiceOptionsInvalid)
}
