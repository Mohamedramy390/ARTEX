"use strict";

const form = document.querySelector("#question-form");
const question = document.querySelector("#question");
const send = document.querySelector("#send");
const result = document.querySelector("#result");
const answer = document.querySelector("#answer");

const toggle = document.querySelector("#store-chat-toggle");
const dialog = document.querySelector("#store-chat-dialog");
if (toggle && dialog) {
  toggle.addEventListener("click", () => {
    dialog.showModal();
    toggle.setAttribute("aria-expanded", "true");
  });
  dialog.addEventListener("close", () => {
    toggle.setAttribute("aria-expanded", "false");
    toggle.focus();
  });
}

document.querySelectorAll("[data-question]").forEach((button) => {
  button.addEventListener("click", () => {
    question.value = button.dataset.question;
    question.focus();
  });
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (send.disabled) return;
  const text = question.value.trim();
  if (!text) {
    question.focus();
    return;
  }

  send.disabled = true;
  result.hidden = false;
  answer.textContent = "المساعد بيجهّز الرد…";
  try {
    const response = await fetch("/v1/help", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question: text, language: "ar" }),
    });
    if (!response.ok) {
      answer.textContent = "المساعد مش متاح دلوقتي. جرّب تاني بعد لحظة.";
      return;
    }
    const reply = await response.json();
    answer.textContent = reply.answer;
  } catch {
    answer.textContent = "الاتصال بالمساعد انقطع. جرّب تاني.";
  } finally {
    send.disabled = false;
  }
});
