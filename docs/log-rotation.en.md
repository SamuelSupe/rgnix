# Local logging and rotation

Available since v0.2.0. In standalone mode, set local file paths with `access_log` and `error_log`. Enable built-in rotation with `rgnix_log_rotation`, or use external logrotate and send **SIGUSR1** after renaming files to reopen them. Local access logging can run alongside [OTLP export](otlp.md).

## Built-in rotation

```nginx
events {}
http {
    access_log /var/log/rgnix/access.log combined;
    error_log /var/log/rgnix/error.log warn;
    rgnix_log_rotation size=100m interval=1d keep=7 gzip=on;

    server {
        listen 8080;
        location / { return 200 "ok"; }
    }
}
```

Create the log directory and grant the service user write access. To try the [runnable example](../examples/logging.conf), run `mkdir -p .local/logs` from the repository root, followed by `rgnix serve -c examples/logging.conf`.

| Setting | Behavior |
|---|---|
| Context | Only `http`. Applies to all explicitly configured regular access and error log files in the process. |
| Default | `rgnix_log_rotation off;` continues to append logs. Enable rotation by setting size or interval. |
| `size=100m` | Rotates before the next record would put the file over the limit. Specify bytes or k/m/g (powers of 1024, case-insensitive), from 1 byte to 1 TiB. |
| `interval=1d` | Rotates on UTC intervals aligned to Unix time. Use s/m/h/d or bare seconds, from 1 second to 365 days. For example, 1d rotates on the first record after midnight UTC. |
| Both thresholds | Set either or both. The first threshold reached triggers rotation. |
| `keep=7` | Keeps the seven most recent archives per file, excluding the current file. Range 1..1000, default 7. Cleanup runs on the next rotation. |
| `gzip=on` | Compresses archives as `.gz`. Default off. The active file always remains appendable text. |

Empty files never rotate. Records are never split across files, so an individual record larger than the size limit can put a file over the threshold. Time-based rotation waits for the next record and creates no empty archives while idle. When opening a nonempty file for the first time, rgnix uses its modification time to identify the interval.

Archives use names like `access.log.rgnix.00000000000000000001[.gz]`. Numbering continues from existing archives. Retention applies only to files with the corresponding base name followed by `.rgnix.`, exactly 20 digits and an optional `.gz` extension. Other files and symbolic links are left alone. This suffix is reserved for rgnix archives.

Access and error logs at the same path share a background writer so rotations cannot overwrite each other. Assign each physical file to a single rgnix process with a single configured path. Avoid sharing a log file between Pods or using path aliases for the same file. Automatic rotation skips stdout/stderr, devices, FIFOs and paths configured as symbolic links.

Rotation preserves file permission bits. The service user creates the new file without chown. The directory must allow file creation, replacement and deletion. rgnix saves the old file before replacing the current path atomically. If creation or replacement fails, it keeps writing to the old file and records an error. If compression fails, the uncompressed archive remains. Monitor error metrics, since persistent filesystem errors can temporarily push file size and retention above the configured limits.

## Reloading and external logrotate

- **SIGHUP** validates the new standalone configuration, applies the rotation policy and reopens the files on success. Invalid configuration leaves the last accepted version in place.
- **SIGUSR1** only reopens cached log files. It leaves configuration and listeners untouched. If reopening fails, writes continue on the old handle. Fix the path and send the signal again.
- Reopening runs in the background and may take a moment. Use `delaycompress` with external compression so the renamed file is compressed on the next cycle.

Disable built-in rotation for files managed by external logrotate.

```nginx
rgnix_log_rotation off;
```

If your systemd unit is named `rgnix.service`, follow this [external rotation example](../examples/logrotate.conf).

```text
/var/log/rgnix/*.log {
    daily
    rotate 7
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        /bin/systemctl kill --kill-whom=main --signal=USR1 rgnix.service
    endscript
}
```

The example lets rgnix create the new file on reopen, so the directory must be writable. If you use logrotate's `create`, set the actual service user and group explicitly. Adjust the service name for your deployment. rgnix creates no PID file. Other process managers should send USR1 to the main rgnix PID they track. The repository does not install a systemd unit or schedule logrotate. Set up scheduling as part of deployment.

See [Reopening NGINX logs](https://nginx.org/en/docs/control.html#logs) and the [logrotate manual](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in).

## Buffering, shutdown and monitoring { #缓冲终止与观测 }

Access logs and explicit `error_log` destinations share a bounded queue of **4,096 records**. One background thread handles file writes, rotation, compression and cleanup. When the queue fills, it drops new records without waiting for disk. Large compression jobs and slow disks can fill the queue. Unconfigured error logs still go to stderr through the default logger.

Graceful shutdown drains requests and OTLP first, then allows up to **5 seconds** for the local queue. Files are written without a per-record fsync. SIGKILL, crashes, a full queue or disk failure can lose logs. This mechanism cannot guarantee a durable audit trail. The chart's default Pod termination grace period is **60 seconds**. With `shutdown.enabled`, the `preStop` delay, request drain, telemetry flush and local log flush all share that period.

| Metric | Meaning |
|---|---|
| `rgnix_log_rotations_total` | Completed local file rotations |
| `rgnix_log_reopens_total` | Files successfully reopened |
| `rgnix_log_io_errors_total{operation}` | Failures by operation (open/write/rotate/reopen/compress/cleanup) |
| `rgnix_access_logs_dropped_total` | Local access logs dropped because the queue filled or opening or writing failed |
| `rgnix_error_logs_dropped_total` | Explicit error logs dropped because the queue filled or opening or writing failed |
| `rgnix_file_logs_pending` | Records queued or being written |
| `rgnix_file_logs_shutdown_pending_total` | Unfinished records at the shutdown drain deadline |

Metrics omit log path labels. File I/O errors go to the process's stderr at a limited rate to avoid sending failures back through the same queue. OTLP has a separate queue and metrics. Local file errors do not stop OTLP export.

Ingress and Helm still default to stdout/stderr, with rotation handled by the container runtime. There is no Ingress file path option or log PVC. If a standalone container writes files, mount a writable directory for the image's UID/GID 10101.

See the [rotation validation record](archive/validations/validation-log-rotation.md) for results and untested cases.
