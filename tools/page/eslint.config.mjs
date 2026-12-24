// What a browser would only notice when somebody clicks there.
import globals from "globals";

export default [
  { linterOptions: { reportUnusedDisableDirectives: "error" } },
  {
    files: ["src/lcc/web/next/*.js"],
    languageOptions: { ecmaVersion: "latest", sourceType: "module", globals: globals.browser },
    rules: {
      "no-undef": "error",
      "no-unused-vars": ["error", { args: "after-used", caughtErrors: "none", ignoreRestSiblings: true }],
      "no-dupe-keys": "error",
      "no-dupe-else-if": "error",
      "no-duplicate-case": "error",
      "no-unreachable": "error",
      "no-self-compare": "error",
      "no-self-assign": "error",
      "no-const-assign": "error",
      "no-redeclare": "error",
      "no-shadow-restricted-names": "error",
      "no-use-before-define": ["error", { functions: false, variables: false }],
      "no-unsafe-negation": "error",
      "no-unsafe-optional-chaining": "error",
      "no-constant-condition": "error",
      "no-constant-binary-expression": "error",
      "no-loss-of-precision": "error",
      "no-fallthrough": "error",
      "no-empty-pattern": "error",
      "use-isnan": "error",
      "valid-typeof": "error",
      eqeqeq: ["error", "smart"],
    },
  },
];
