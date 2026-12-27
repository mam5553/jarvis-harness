import {test,expect} from "vitest";
import {capabilities} from "../package-info.js";
test("offline scaffold cannot authorize actions",()=>{
  expect(capabilities).toEqual({stage:0,server:false,approvals:false,desktop:false});
  expect(()=>{capabilities.desktop=true;}).toThrow();
});
