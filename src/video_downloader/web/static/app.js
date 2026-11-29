"use strict";

(function () {
  const POLL_INTERVAL_MS = 400;

  const ALLOWED_PLATFORMS = new Set([
    "youtube",
    "facebook",
    "instagram",
    "tiktok",
    "twitter_x",
    "vimeo",
    "twitch",
    "reddit",
    "linkedin",
    "pinterest",
    "threads",
    "bilibili",
    "kick",
    "rumble",
    "dailymotion",
    "direct_media",
  ]);

  const ALLOWED_STATUSES = new Set([
    "queued",
    "running",
    "merging",
    "completed",
    "failed",
    "cancelled",
  ]);

  const ACTIVE_STATUSES = new Set(["queued", "running", "merging"]);

  const elConnectionPill = document.getElementById("connection-pill");
  const elDemoModePill = document.getElementById("demo-mode-pill");
  const elSecDomainBadge = document.getElementById("sec-domain-badge");

  const elMetricActiveThreads = document.getElementById("metric-active-threads");
  const elMetricThreadSub = document.getElementById("metric-thread-sub");
  const elMetricQueued = document.getElementById("metric-queued");
  const elMetricRunning = document.getElementById("metric-running");
  const elMetricCompleted = document.getElementById("metric-completed");
  const elMetricFailed = document.getElementById("metric-failed");
  const elMetricTotalJobs = document.getElementById("metric-total-jobs");
  const elMetricSpeed = document.getElementById("metric-speed");
  const elMetricDomainLimit = document.getElementById("metric-domain-limit");
  const elMetricDomainActive = document.getElementById("metric-domain-active");

  const elForm = document.getElementById("download-form");
  const elUrlsInput = document.getElementById("urls-input");
  const elTitleInput = document.getElementById("title-input");
  const elThreadsSelect = document.getElementById("threads-select");
  const elSubmitBtn = document.getElementById("btn-submit");
  const elDemoSeedBtn = document.getElementById("btn-demo-seed");
  const elFeedback = document.getElementById("form-feedback");

  const elJobsContainer = document.getElementById("jobs-container");
  const elJobsSummaryMeta = document.getElementById("jobs-summary-meta");
  const elOpenDownloadsBtn = document.getElementById("btn-open-downloads-folder");

  let pollInFlight = false;

  function setFeedback(message, isError) {
    elFeedback.textContent = message || "";
    elFeedback.className = "form-feedback";
    if (message) {
      elFeedback.classList.add(isError ? "form-feedback--error" : "form-feedback--ok");
    }
  }

  function formatBytes(bytes) {
    const val = Number(bytes) || 0;
    if (val <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let idx = 0;
    let num = val;
    while (num >= 1024 && idx < units.length - 1) {
      num /= 1024;
      idx += 1;
    }
    return idx === 0 ? num + " B" : num.toFixed(2) + " " + units[idx];
  }

  function formatSpeedMBs(bps) {
    const val = Number(bps) || 0;
    return (val / (1024 * 1024)).toFixed(2) + " MB/s";
  }

  function formatJobSpeed(bps) {
    const val = Number(bps) || 0;
    if (val <= 0) return "0.00 MB/s";
    if (val >= 1024 * 1024) {
      return (val / (1024 * 1024)).toFixed(2) + " MB/s";
    }
    return (val / 1024).toFixed(1) + " KB/s";
  }

  function formatEta(seconds) {
    if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds))) {
      return "--";
    }
    const sec = Math.max(0, Math.round(Number(seconds)));
    const mins = Math.floor(sec / 60);
    const rem = sec % 60;
    if (mins > 0) {
      return mins + "m " + String(rem).padStart(2, "0") + "s";
    }
    return rem + "s";
  }

  function safePlatform(raw) {
    const val = String(raw || "direct_media").toLowerCase();
    return ALLOWED_PLATFORMS.has(val) ? val : "direct_media";
  }

  function safeStatus(raw) {
    const val = String(raw || "queued").toLowerCase();
    return ALLOWED_STATUSES.has(val) ? val : "queued";
  }

  function createEl(tag, className, textContent) {
    const el = document.createElement(tag);
    if (className) {
      el.className = className;
    }
    if (textContent !== undefined && textContent !== null) {
      el.textContent = String(textContent);
    }
    return el;
  }

  function updateMetrics(jobs, stats, demoEnabled) {
    const safeStats = stats && typeof stats === "object" ? stats : {};

    let queued = 0;
    let running = 0;
    let completed = 0;
    let failed = 0;
    let computedSpeed = 0;
    let computedActiveThreads = 0;

    for (const job of jobs) {
      const status = safeStatus(job.status);
      if (status === "queued") queued += 1;
      else if (status === "running" || status === "merging") {
        running += 1;
        computedSpeed += Number(job.speed_bps) || 0;
      } else if (status === "completed") completed += 1;
      else if (status === "failed") failed += 1;

      if (Array.isArray(job.segments)) {
        for (const seg of job.segments) {
          if (seg && (seg.status === "running" || seg.status === "downloading")) {
            computedActiveThreads += 1;
          }
        }
      }
    }

    const qCount = safeStats.queued ?? queued;
    const rCount =
      safeStats.running !== undefined
        ? Number(safeStats.running) + Number(safeStats.merging || 0)
        : running;
    const cCount = safeStats.completed ?? completed;
    const fCount = safeStats.failed ?? failed;

    const activeThreads =
      safeStats.active_worker_threads ??
      safeStats.active_threads ??
      computedActiveThreads;

    const aggSpeedBps =
      safeStats.aggregate_speed_bps ??
      safeStats.total_speed_bps ??
      safeStats.speed_bps ??
      computedSpeed;

    const domainLimit = safeStats.per_domain_limit ?? safeStats.domain_limit ?? "--";
    const maxJobs = safeStats.max_concurrent_jobs ?? "--";

    elMetricActiveThreads.textContent = String(activeThreads);
    elMetricThreadSub.textContent = "Max concurrent jobs: " + String(maxJobs);
    elMetricQueued.textContent = String(qCount);
    elMetricRunning.textContent = String(rCount);
    elMetricCompleted.textContent = String(cCount);
    elMetricFailed.textContent = String(fCount);
    elMetricTotalJobs.textContent = String(jobs.length) + " total jobs tracked";
    elMetricSpeed.textContent = formatSpeedMBs(aggSpeedBps);
    elMetricDomainLimit.textContent =
      domainLimit === "--" ? "--" : String(domainLimit) + " / domain";

    elSecDomainBadge.textContent =
      domainLimit === "--"
        ? "Per-Domain Rate Limit: Active"
        : "Per-Domain Rate Limit: " + String(domainLimit) + " concurrent/host";

    const domainMap =
      safeStats.active_per_domain ??
      safeStats.domain_active ??
      safeStats.active_domains ??
      safeStats.domains;
    if (domainMap && typeof domainMap === "object" && Object.keys(domainMap).length > 0) {
      const entries = Object.entries(domainMap).map(
        ([host, cnt]) => String(host) + ":" + String(cnt)
      );
      elMetricDomainActive.textContent = entries.join(" | ");
    } else {
      elMetricDomainActive.textContent = "No active domain locks";
    }

    if (demoEnabled) {
      elDemoModePill.textContent = "DEMO STREAMS: READY";
      elDemoModePill.className = "status-pill status-pill--demo";
      elDemoSeedBtn.disabled = false;
    } else {
      elDemoModePill.textContent = "DEMO STREAMS: OFF";
      elDemoModePill.className = "status-pill";
      elDemoSeedBtn.disabled = true;
    }
  }

  function buildSegmentElement(seg) {
    const idx = Number(seg.segment_index ?? 0);
    const threadLabel = seg.thread_name ? String(seg.thread_name) : "Thread-" + idx;
    const segStatus = String(seg.status || "pending");
    const pct = Math.max(0, Math.min(100, Number(seg.progress_percent) || 0));

    const item = createEl("div", "segment-item");

    const head = createEl("div", "segment-head");
    const left = createEl("span", "", "Seg #" + idx + " [" + threadLabel + "]");
    const right = createEl("span", "", pct.toFixed(0) + "% (" + segStatus + ")");
    head.appendChild(left);
    head.appendChild(right);

    const startB = Number(seg.start_byte ?? 0);
    const endB = Number(seg.end_byte ?? 0);
    const rangeText =
      endB >= startB
        ? "bytes " + startB.toLocaleString() + " - " + endB.toLocaleString()
        : formatBytes(seg.downloaded_bytes);
    const rangeEl = createEl("div", "segment-range", rangeText);

    const track = createEl("div", "segment-track");
    const fill = createEl("div", "segment-fill");
    if (segStatus === "completed") {
      fill.classList.add("segment-fill--completed");
    }
    fill.style.width = pct.toFixed(1) + "%";
    track.appendChild(fill);

    item.appendChild(head);
    item.appendChild(rangeEl);
    item.appendChild(track);
    return item;
  }

  function buildJobCard(job) {
    const platform = safePlatform(job.platform);
    const status = safeStatus(job.status);
    const pct = Math.max(0, Math.min(100, Number(job.progress_percent) || 0));

    const card = createEl("article", "job-card");

    // Header row
    const header = createEl("div", "job-card__header");
    const titleGroup = createEl("div", "job-card__title-group");

    const badges = createEl("div", "job-card__badges");
    badges.appendChild(
      createEl(
        "span",
        "platform-badge platform-badge--" + platform,
        platform.toUpperCase()
      )
    );
    badges.appendChild(
      createEl("span", "status-badge status-badge--" + status, status.toUpperCase())
    );
    badges.appendChild(
      createEl(
        "span",
        "panel-meta",
        String(job.threads_allocated ?? 1) + " threads"
      )
    );

    const titleText = job.title ? String(job.title) : String(job.url || job.job_id);
    const titleEl = createEl("div", "job-card__title", titleText);
    const urlEl = createEl("div", "job-card__url", job.url || "");

    titleGroup.appendChild(badges);
    titleGroup.appendChild(titleEl);
    titleGroup.appendChild(urlEl);

    const actions = createEl("div", "job-card__actions");
    if (status === "completed" && job.job_id) {
      const openBtn = createEl("button", "btn btn-folder", "Open Folder");
      openBtn.type = "button";
      openBtn.addEventListener("click", function () {
        openJobFolder(String(job.job_id), openBtn);
      });
      actions.appendChild(openBtn);
    }
    if (ACTIVE_STATUSES.has(status) && job.job_id) {
      const cancelBtn = createEl("button", "btn btn-cancel", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", function () {
        cancelJob(String(job.job_id), cancelBtn);
      });
      actions.appendChild(cancelBtn);
    }

    header.appendChild(titleGroup);
    header.appendChild(actions);
    card.appendChild(header);

    // Overall progress bar
    const progressWrap = createEl("div", "job-progress-wrap");
    const track = createEl("div", "progress-track");
    const fill = createEl("div", "progress-fill progress-fill--" + status);
    fill.style.width = pct.toFixed(1) + "%";
    track.appendChild(fill);
    progressWrap.appendChild(track);

    const statsRow = createEl("div", "job-stats-row");
    const progressLabel =
      pct.toFixed(1) +
      "% (" +
      formatBytes(job.downloaded_bytes) +
      " / " +
      formatBytes(job.total_bytes) +
      ")";
    statsRow.appendChild(createEl("span", "", progressLabel));
    statsRow.appendChild(
      createEl(
        "span",
        "",
        "Speed: " +
          formatJobSpeed(job.speed_bps) +
          " | ETA: " +
          formatEta(job.eta_seconds)
      )
    );
    progressWrap.appendChild(statsRow);
    card.appendChild(progressWrap);

    // Output path & SHA-256
    if (job.output_path || job.sha256) {
      const metaRow = createEl("div", "job-meta-row");
      if (job.output_path) {
        metaRow.appendChild(createEl("span", "", "File: " + String(job.output_path)));
      }
      if (job.sha256) {
        const shaPrefix = String(job.sha256).slice(0, 16);
        metaRow.appendChild(createEl("span", "", "SHA-256: " + shaPrefix + "..."));
      }
      card.appendChild(metaRow);
    }

    // Error banner
    if (job.error_message) {
      card.appendChild(
        createEl("div", "job-error", "Error: " + String(job.error_message))
      );
    }

    // Multi-Thread Byte-Range Segment Visualizer
    if (Array.isArray(job.segments) && job.segments.length > 0) {
      const segGrid = createEl("div", "segments-grid");
      for (const seg of job.segments) {
        segGrid.appendChild(buildSegmentElement(seg));
      }
      card.appendChild(segGrid);
    }

    return card;
  }

  function renderJobs(jobs) {
    if (!Array.isArray(jobs) || jobs.length === 0) {
      const empty = createEl(
        "div",
        "empty-state",
        "No download jobs queued yet. Submit a URL above or launch the 5-platform multi-thread demo batch."
      );
      elJobsContainer.replaceChildren(empty);
      elJobsSummaryMeta.textContent = "0 jobs | Polling every 400ms";
      return;
    }

    const fragment = document.createDocumentFragment();
    const ordered = jobs.slice().sort(function (a, b) {
      return (Number(b.created_at) || 0) - (Number(a.created_at) || 0);
    });
    for (const job of ordered) {
      fragment.appendChild(buildJobCard(job));
    }
    elJobsContainer.replaceChildren(fragment);
    elJobsSummaryMeta.textContent =
      String(jobs.length) + " jobs | Polling every 400ms";
  }

  async function refreshJobs() {
    if (pollInFlight) return;
    pollInFlight = true;
    try {
      const resp = await fetch("/api/jobs", { cache: "no-store" });
      if (!resp.ok) {
        throw new Error("HTTP " + resp.status);
      }
      const data = await resp.json();
      const jobs = Array.isArray(data.jobs) ? data.jobs : [];
      updateMetrics(jobs, data.stats, Boolean(data.demo_enabled));
      renderJobs(jobs);
      elConnectionPill.textContent = "LIVE TELEMETRY";
      elConnectionPill.className = "status-pill status-pill--live";
    } catch (err) {
      elConnectionPill.textContent = "DISCONNECTED";
      elConnectionPill.className = "status-pill status-pill--error";
    } finally {
      pollInFlight = false;
    }
  }

  async function cancelJob(jobId, btnEl) {
    btnEl.disabled = true;
    try {
      const resp = await fetch(
        "/api/jobs/" + encodeURIComponent(jobId) + "/cancel",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({}),
        }
      );
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback(data.error || "Cancel request failed", true);
      } else {
        await refreshJobs();
      }
    } catch (err) {
      setFeedback("Network error while cancelling job", true);
    } finally {
      btnEl.disabled = false;
    }
  }

  async function handleFormSubmit(event) {
    event.preventDefault();
    setFeedback("", false);

    const rawLines = elUrlsInput.value
      .split(/\r?\n/)
      .map(function (line) {
        return line.trim();
      })
      .filter(Boolean);

    if (rawLines.length === 0) {
      setFeedback("Please enter at least one valid http(s) URL.", true);
      return;
    }

    const threads = parseInt(elThreadsSelect.value, 10) || 4;
    const customTitle = elTitleInput.value.trim();

    let payload;
    if (rawLines.length === 1) {
      payload = {
        url: rawLines[0],
        threads: threads,
      };
      if (customTitle) {
        payload.title = customTitle;
      }
    } else {
      payload = {
        items: rawLines.map(function (url) {
          return { url: url, threads: threads };
        }),
      };
    }

    elSubmitBtn.disabled = true;
    try {
      const resp = await fetch("/api/jobs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback(data.error || "Failed to queue download(s)", true);
        return;
      }
      const count = Array.isArray(data.jobs) ? data.jobs.length : 1;
      elUrlsInput.value = "";
      elTitleInput.value = "";
      setFeedback("Queued " + count + " download job(s) successfully.", false);
      await refreshJobs();
    } catch (err) {
      setFeedback("Network error submitting job(s).", true);
    } finally {
      elSubmitBtn.disabled = false;
    }
  }

  async function handleDemoSeed() {
    setFeedback("", false);
    elDemoSeedBtn.disabled = true;
    try {
      const resp = await fetch("/api/demo/seed", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback(data.error || "Unable to start demo batch", true);
        return;
      }
      const count = Array.isArray(data.jobs) ? data.jobs.length : 5;
      setFeedback(
        "Launched " + count + "-platform concurrent multi-thread demo batch.",
        false
      );
      await refreshJobs();
    } catch (err) {
      setFeedback("Network error launching demo batch.", true);
    } finally {
      elDemoSeedBtn.disabled = false;
    }
  }

  async function openJobFolder(jobId, btnEl) {
    if (btnEl) btnEl.disabled = true;
    try {
      const resp = await fetch(
        "/api/jobs/" + encodeURIComponent(jobId) + "/open-folder",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({}),
        }
      );
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback(data.error || "Could not open folder", true);
      } else {
        const target = data.selected_file || data.directory || "downloads";
        setFeedback("Opened folder in Explorer: " + String(target), false);
      }
    } catch (err) {
      setFeedback("Network error while opening folder", true);
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  }

  async function openDownloadsFolder() {
    if (elOpenDownloadsBtn) elOpenDownloadsBtn.disabled = true;
    try {
      const resp = await fetch("/api/open-folder", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback(data.error || "Could not open downloads folder", true);
      } else {
        setFeedback(
          "Opened downloads folder: " + String(data.directory || "downloads"),
          false
        );
      }
    } catch (err) {
      setFeedback("Network error while opening downloads folder", true);
    } finally {
      if (elOpenDownloadsBtn) elOpenDownloadsBtn.disabled = false;
    }
  }

  elForm.addEventListener("submit", handleFormSubmit);
  elDemoSeedBtn.addEventListener("click", handleDemoSeed);
  if (elOpenDownloadsBtn) {
    elOpenDownloadsBtn.addEventListener("click", openDownloadsFolder);
  }

  refreshJobs();
  window.setInterval(refreshJobs, POLL_INTERVAL_MS);
})();
