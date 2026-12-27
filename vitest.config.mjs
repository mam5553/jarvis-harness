import { defineConfig } from "vitest/config";
export default defineConfig({envDir:false, test:{include:["dashboard/tests/**/*.test.js"],maxWorkers:1,environment:"node"}});
