export function allocationLabel(value) {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]?|100)$/.test(value)) {
    throw new Error("Invalid allocation");
  }
  return value + "%";
}

export function bindSliders(root) {
  for (const slider of root.querySelectorAll('input[type="range"][name="percent"]')) {
    const output = slider.parentElement.querySelector("output");
    const update = () => { output.textContent = allocationLabel(slider.value); };
    slider.addEventListener("input", update);
    update();
  }
}

/* global document */
if (typeof document !== "undefined") bindSliders(document);
