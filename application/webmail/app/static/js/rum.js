(function () {
  "use strict";

  var pageName = (document.body && document.body.dataset && document.body.dataset.page) || window.location.pathname;
  var metrics = {
    page: pageName,
    source: "rum",
    navigation_ms: null,
    fcp_ms: null,
    lcp_ms: null,
    inp_ms: null,
    cls: 0
  };
  var sent = false;

  function sendRumBeacon(extra) {
    var payload = Object.assign({}, metrics, extra || {});
    var body = JSON.stringify(payload);
    if (navigator.sendBeacon) {
      var blob = new Blob([body], { type: "application/json" });
      navigator.sendBeacon("/api/rum/collect", blob);
    } else if (window.fetch) {
      window.fetch("/api/rum/collect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: body,
        keepalive: true
      }).catch(function () {});
    }
  }

  function flushPageMetrics() {
    if (sent) {
      return;
    }
    sent = true;
    var navEntries = performance.getEntriesByType ? performance.getEntriesByType("navigation") : [];
    if (navEntries && navEntries.length > 0) {
      var nav = navEntries[0];
      var loadDuration = nav.loadEventEnd > 0 ? nav.loadEventEnd - nav.startTime : nav.domComplete - nav.startTime;
      if (loadDuration >= 0) {
        metrics.navigation_ms = Math.round(loadDuration * 100) / 100;
      }
    }
    sendRumBeacon();
  }

  if (typeof PerformanceObserver !== "undefined") {
    try {
      new PerformanceObserver(function (list) {
        list.getEntries().forEach(function (entry) {
          if (entry.name === "first-contentful-paint") {
            metrics.fcp_ms = Math.round(entry.startTime * 100) / 100;
          }
        });
      }).observe({ type: "paint", buffered: true });
    } catch (e) {}

    try {
      new PerformanceObserver(function (list) {
        var entries = list.getEntries();
        if (entries.length > 0) {
          var last = entries[entries.length - 1];
          metrics.lcp_ms = Math.round(last.startTime * 100) / 100;
        }
      }).observe({ type: "largest-contentful-paint", buffered: true });
    } catch (e) {}

    try {
      new PerformanceObserver(function (list) {
        list.getEntries().forEach(function (entry) {
          if (!entry.hadRecentInput) {
            metrics.cls = Math.round((metrics.cls + entry.value) * 10000) / 10000;
          }
        });
      }).observe({ type: "layout-shift", buffered: true });
    } catch (e) {}

    try {
      new PerformanceObserver(function (list) {
        list.getEntries().forEach(function (entry) {
          if (metrics.inp_ms === null || entry.duration > metrics.inp_ms) {
            metrics.inp_ms = Math.round(entry.duration * 100) / 100;
          }
        });
      }).observe({ type: "event", buffered: true, durationThreshold: 16 });
    } catch (e) {}
  }

  window.addEventListener("error", function (event) {
    sendRumBeacon({
      js_error: {
        type: "Error",
        message: (event && event.message) ? String(event.message).slice(0, 200) : "Unknown JS error"
      }
    });
  });

  window.addEventListener("unhandledrejection", function (event) {
    var reason = (event && event.reason) ? String(event.reason) : "Unhandled promise rejection";
    sendRumBeacon({
      js_error: {
        type: "UnhandledRejection",
        message: reason.slice(0, 200)
      }
    });
  });

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden") {
      flushPageMetrics();
    }
  });
  window.addEventListener("pagehide", flushPageMetrics);
})();
