package cmd

import (
	"io"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeployCommand_TLSValidation(t *testing.T) {
	tests := []struct {
		name          string
		hosts         []string
		certPath      string
		keyPath       string
		pathPrefixes  []string
		expectError   bool
		expectedError string
	}{
		{
			name:          "no hosts and no custom certificate",
			hosts:         []string{},
			expectError:   true,
			expectedError: "host must be set when using automatic TLS",
		},
		{
			name:          "explicit empty host and no custom certificate",
			hosts:         []string{""},
			expectError:   true,
			expectedError: "host must be set when using automatic TLS",
		},
		{
			name:        "no hosts with custom certificate",
			hosts:       []string{},
			certPath:    "cert.pem",
			keyPath:     "key.pem",
			expectError: false,
		},
		{
			name:        "hosts without custom certificate",
			hosts:       []string{"example.com"},
			expectError: false,
		},
		{
			name:        "hosts with custom certificate",
			hosts:       []string{"example.com"},
			certPath:    "cert.pem",
			keyPath:     "key.pem",
			expectError: false,
		},
		{
			name:        "wildcard host with custom certificate",
			hosts:       []string{"*.example.com"},
			certPath:    "cert.pem",
			keyPath:     "key.pem",
			expectError: false,
		},
		{
			name:          "non-root path prefix",
			hosts:         []string{"example.com"},
			pathPrefixes:  []string{"/api"},
			expectError:   true,
			expectedError: "TLS settings must be specified on the root path service",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := newDeployCommand()

			cmd.args.ServiceOptions.Hosts = tt.hosts
			cmd.args.ServiceOptions.PathPrefixes = tt.pathPrefixes
			cmd.args.ServiceOptions.TLSEnabled = true
			cmd.args.ServiceOptions.TLSCertificatePath = tt.certPath
			cmd.args.ServiceOptions.TLSPrivateKeyPath = tt.keyPath

			mockCmd := &cobra.Command{}

			err := cmd.preRun(mockCmd, []string{"test-service"})

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.expectedError)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestDeployCommand_CertificateFlagPairing(t *testing.T) {
	execute := func(args ...string) error {
		cmd := newDeployCommand()
		cmd.cmd.RunE = func(cmd *cobra.Command, args []string) error { return nil }
		cmd.cmd.SetOut(io.Discard)
		cmd.cmd.SetErr(io.Discard)
		cmd.cmd.SetArgs(args)
		return cmd.cmd.Execute()
	}

	err := execute("service1", "--target", "web-1:3000", "--host", "app.example.com", "--tls", "--tls-certificate-path", "cert.pem")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "they must all be set")

	err = execute("service1", "--target", "web-1:3000", "--host", "app.example.com", "--tls", "--tls-private-key-path", "key.pem")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "they must all be set")

	err = execute("service1", "--target", "web-1:3000", "--tls", "--tls-certificate-path", "cert.pem")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "host must be set when using automatic TLS")

	err = execute("service1", "--target", "web-1:3000", "--tls")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "host must be set when using automatic TLS")

	err = execute("service1", "--target", "web-1:3000", "--tls", "--tls-certificate-path", "cert.pem", "--tls-private-key-path", "key.pem")
	require.NoError(t, err)
}

func TestDeployCommand_CanonicalHostValidation(t *testing.T) {
	tests := []struct {
		name          string
		hosts         []string
		canonicalHost string
		expectError   bool
		expectedError string
	}{
		{
			name:          "valid canonical host in hosts list",
			hosts:         []string{"example.com", "www.example.com"},
			canonicalHost: "example.com",
			expectError:   false,
		},
		{
			name:          "valid canonical host in hosts list with www",
			hosts:         []string{"example.com", "www.example.com"},
			canonicalHost: "www.example.com",
			expectError:   false,
		},
		{
			name:          "canonical host not in hosts list",
			hosts:         []string{"example.com", "www.example.com"},
			canonicalHost: "api.example.com",
			expectError:   true,
			expectedError: "canonical-host 'api.example.com' must be present in the hosts list: [example.com www.example.com]",
		},
		{
			name:          "canonical host empty with hosts",
			hosts:         []string{"example.com", "www.example.com"},
			canonicalHost: "",
			expectError:   false,
		},
		{
			name:          "canonical host with no hosts",
			hosts:         []string{},
			canonicalHost: "example.com",
			expectError:   false,
		},
		{
			name:          "both canonical host and hosts empty",
			hosts:         []string{},
			canonicalHost: "",
			expectError:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := newDeployCommand()

			cmd.args.ServiceOptions.Hosts = tt.hosts
			cmd.args.ServiceOptions.CanonicalHost = tt.canonicalHost
			cmd.args.ServiceOptions.TLSEnabled = false

			mockCmd := &cobra.Command{}

			err := cmd.preRun(mockCmd, []string{"test-service"})

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.expectedError)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
