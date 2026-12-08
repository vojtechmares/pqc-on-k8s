import eslintPluginAstro from 'eslint-plugin-astro';

// Accessibility lint for the HTML in the .astro templates. oxlint was tried first and cannot do
// this: it only lints the script part of .astro files, not the markup.
export default [
  ...eslintPluginAstro.configs['jsx-a11y-recommended'],
  { ignores: ['dist/', '.astro/', 'node_modules/'] },
];
