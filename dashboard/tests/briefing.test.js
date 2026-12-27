import {test, expect} from "vitest";
import {allocationLabel, bindSliders} from "../controls.js";

test("allocation accepts only integer percentages", () => {
  for (const value of ["0", "37", "100"]) expect(allocationLabel(value)).toBe(value + "%");
  for (const value of [-1, 50, "101", "1.2", "01", " 2", "NaN"]) {
    expect(() => allocationLabel(value)).toThrow();
  }
});

test("mobile slider updates its visible percentage", () => {
  const output = {textContent: ""};
  let update;
  const slider = {value: "20", parentElement: {querySelector: () => output},
    addEventListener: (event, callback) => {expect(event).toBe("input"); update = callback;}};
  bindSliders({querySelectorAll: () => [slider]});
  expect(output.textContent).toBe("20%");
  slider.value = "75";
  update();
  expect(output.textContent).toBe("75%");
});
