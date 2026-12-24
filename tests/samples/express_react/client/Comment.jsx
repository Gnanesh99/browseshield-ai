export function Comment({ body }) {
  return <div className="comment" dangerouslySetInnerHTML={{ __html: body }} />;
}

export function showStatus(message) {
  document.getElementById("status").innerHTML = message;
}

export function showBanner(name) {
  const box = document.querySelector("#banner");
  box.insertAdjacentHTML("beforeend", "<p>Hello " + name + "</p>");
}
