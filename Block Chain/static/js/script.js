// DataVault — shared front-end behaviour

document.addEventListener("DOMContentLoaded", function () {

  // Mobile sidebar toggle
  const toggleBtn = document.getElementById("sidebarToggle");
  const sidebar = document.querySelector(".sidebar");
  if (toggleBtn && sidebar) {
    toggleBtn.addEventListener("click", function () {
      sidebar.classList.toggle("show-mobile");
    });
  }

  // Generic confirm-before-submit for any form with data-confirm="..."
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      const message = form.getAttribute("data-confirm");
      if (!window.confirm(message)) {
        e.preventDefault();
      }
    });
  });

  // Auto-dismiss flash alerts after 4 seconds
  document.querySelectorAll(".alert-auto").forEach(function (alert) {
    setTimeout(function () {
      alert.classList.remove("show");
      setTimeout(() => alert.remove(), 300);
    }, 4000);
  });

  // Mark notifications as read when dropdown is opened
  const notifToggle = document.getElementById("notifDropdown");
  const notifForm = document.getElementById("markReadForm");
  if (notifToggle && notifForm) {
    notifToggle.addEventListener("click", function () {
      const badge = notifToggle.querySelector(".badge-dot");
      if (badge) {
        fetch(notifForm.action, { method: "POST" })
          .then(() => badge.remove())
          .catch(() => {});
      }
    });
  }
});
