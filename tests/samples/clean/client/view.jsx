import DOMPurify from "dompurify";

export function Post({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}

export function show(message) {
  const box = document.getElementById("status");
  box.innerHTML = "";
  box.textContent = message;
  setTimeout(() => box.remove(), 1000);
}

export async function save(axios, data) {
  await axios.post("/api/save", data);
}

export const text = "Do not use eval(x) or innerHTML = x here";
