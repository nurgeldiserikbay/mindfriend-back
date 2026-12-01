import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist', 'node_modules', 'jest.config.js'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    rules: {
      // Never log request bodies, codes, tokens or e-mail (doc 27, INF05).
      'no-console': 'error',
    },
  },
);
