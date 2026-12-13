const language = document.querySelector(".language");
document.addEventListener("click", event => {
  if (!language.contains(event.target)) language.open = false;
});
document.addEventListener("keydown", event => {
  if (language.open && event.key === "Escape") {
    language.open = false;
    language.querySelector("summary").focus();
  }
});
