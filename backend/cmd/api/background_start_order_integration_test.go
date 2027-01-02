// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// backgroundStarts are the lines that the API logs, in the goroutine of main, just before it starts
// each worker that changes stored data.
var backgroundStarts = []string{
	"Terraform Drift Detection Service started",
	"Runner Monitor Service started",
	"Ansible scheduler started",
	"Starting the state object disposal",
	"Starting the object disposal",
	"Starting the tombstone purge",
	"Starting the playbook snapshot cleanup",
	"Starting the run log archiver",
	"Starting the cache janitor",
	"Starting the storage measurer",
}

// TestARefusedStartDoesNoBackgroundWork runs the built API on a database with a due drift check and an
// expired workspace. A start that ends on an occupied port touches neither; one that serves does both.
func TestARefusedStartDoesNoBackgroundWork(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_start_order_", &gorm.Config{})
	require.NoError(t, testschema.Ensure(db))
	dsn, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	var name string
	require.NoError(t, db.Raw("SELECT current_database()").Scan(&name).Error)
	password, _ := dsn.User.Password()

	org := models.Organization{Name: "start-order"}
	require.NoError(t, db.Create(&org).Error)
	project := models.Project{OrganizationID: org.ID, Name: "start-order"}
	require.NoError(t, db.Create(&project).Error)
	due := time.Now().Add(-time.Minute)
	checked := models.Workspace{
		ProjectID: project.ID, Name: "checked", DriftDetectionEnabled: true,
		DriftDetectionSchedule: "* * * * *", NextDriftCheckAt: &due,
	}
	require.NoError(t, db.Create(&checked).Error)
	configuration := models.ConfigurationVersion{WorkspaceID: checked.ID, Status: models.ConfigurationVersionStatusUploaded}
	require.NoError(t, db.Create(&configuration).Error)
	// The start reads stored configuration archives to check the encryption key.
	store := storagetest.NewMemory()
	archive := "configuration-versions/" + configuration.ID + "/config.tar.gz"
	require.NoError(t, store.Put(t.Context(), archive, []byte("archive")))
	expired := models.Workspace{
		ProjectID: project.ID, Name: "expired",
		DeletedAt: gorm.DeletedAt{Time: due, Valid: true}, PurgeAfter: &due,
	}
	require.NoError(t, db.Create(&expired).Error)
	counts := func(t require.TestingT) (runs, tombstones int64) {
		require.NoError(t, db.Model(&models.Run{}).Where("workspace_id = ?", checked.ID).Count(&runs).Error)
		require.NoError(t, db.Unscoped().Model(&models.Workspace{}).Where("id = ?", expired.ID).Count(&tombstones).Error)
		return runs, tombstones
	}

	redis := miniredis.RunT(t)
	env := append(s3Double(t, store, true), isolatedEnv(map[string]string{
		"DATABASE_HOST": dsn.Hostname(), "DATABASE_PORT": dsn.Port(), "DATABASE_NAME": name,
		"DATABASE_USER": dsn.User.Username(), "DATABASE_PASSWORD": password, "DATABASE_SSLMODE": "disable",
		"REDIS_HOST": redis.Host(), "REDIS_PORT": redis.Port(),
		"SERVER_HOST": "127.0.0.1", "SERVER_PORT": "0", "DEV_INSECURE_KEY": "1",
	})...)
	occupied := listenLoopback(t)

	t.Run("refused", func(t *testing.T) {
		code, out := runAPI(t, t.TempDir(), append(env, "METRICS_ADDR="+occupied.Addr().String()))
		require.Equal(t, 1, code, out)
		require.Contains(t, out, "binding the metrics address METRICS_ADDR")
		for _, line := range backgroundStarts {
			if strings.Contains(out, line) {
				t.Errorf("a start that was refused logged %q", line)
			}
		}
		runs, tombstones := counts(t)
		assert.Zero(t, runs, "drift runs")
		assert.Equal(t, int64(1), tombstones, "expired workspaces")
	})

	t.Run("serving", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, apiBinary(t)) //nolint:gosec // G204: runs the binary this test just built
		cmd.Dir, cmd.Env = t.TempDir(), append(env, "METRICS_ADDR=127.0.0.1:0")
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		require.NoError(t, cmd.Start())
		done := assert.EventuallyWithT(t, func(c *assert.CollectT) {
			runs, tombstones := counts(c)
			assert.Equal(c, int64(1), runs, "drift runs")
			assert.Zero(c, tombstones, "expired workspaces")
		}, 90*time.Second, 100*time.Millisecond)
		require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
		err := cmd.Wait()
		if err != nil || !done {
			t.Fatalf("the API ended with %v:\n%s", err, out.String())
		}
		for _, line := range backgroundStarts {
			if !strings.Contains(out.String(), line) {
				t.Errorf("a start that serves did not log %q", line)
			}
		}
	})
}
