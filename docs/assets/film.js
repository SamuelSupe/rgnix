const filmLink = document.querySelector(".film-link");
const film = document.getElementById("film");
const player = film.querySelector("video");

filmLink.addEventListener("click", event => {
  if (!film.showModal || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  film.showModal();
  if (!player.src) player.src = filmLink.href;
  player.play().catch(() => {
    // Native controls remain available if the browser requires another tap.
  });
});

film.querySelector("button").addEventListener("click", () => film.close());
film.addEventListener("click", event => {
  if (event.target === film) film.close();
});
film.addEventListener("close", () => player.pause());
