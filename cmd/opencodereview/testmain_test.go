// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"os"
	"testing"

	"github.com/alibaba/open-code-review/internal/gitcmd"
)

const testHomeIsolatedEnv = "OCR_TEST_HOME_ISOLATED"

// testAsProgramEnv makes this binary behave as ocr itself, for commands that
// start ocr again.
const testAsProgramEnv = "OCR_TEST_AS_PROGRAM"

func TestMain(m *testing.M) {
	gitcmd.UnsetViewEnv()

	if os.Getenv(testAsProgramEnv) == "1" {
		rootCmd.SetArgs(os.Args[1:])
		os.Exit(run())
	}

	// Helper subprocesses re-exec this binary and must keep the isolated home
	// their parent selected, so both processes read and write the same config.
	if os.Getenv(testHomeIsolatedEnv) == "1" {
		os.Exit(m.Run())
	}

	tmp, err := os.MkdirTemp("", "ocr-test-*")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv(testHomeIsolatedEnv, "1")
	_ = os.Unsetenv("OCR_HOME")
	_ = os.Setenv("HOME", tmp)
	_ = os.Setenv("USERPROFILE", tmp)

	code := m.Run()

	_ = os.RemoveAll(tmp)
	os.Exit(code)
}
