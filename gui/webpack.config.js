/**
 * webpack.config.js — Build configuration for the Specter GUI bundle.
 *
 * Produces gui/bundle.js from gui/main.js.
 * Run:
 *   npm run build   → production (minified)
 *   npm run dev     → development watch mode
 */

const path = require('path');

module.exports = (env, argv) => {
  const isProd = argv && argv.mode === 'production';

  return {
    entry: path.resolve(__dirname, 'main.js'),

    output: {
      path:     __dirname,
      filename: 'bundle.js',
    },

    // Source maps: full in dev, hidden in prod (for debugging without leaking source)
    devtool: isProd ? 'hidden-source-map' : 'eval-source-map',

    resolve: {
      extensions: ['.js', '.jsx'],
    },

    module: {
      rules: [
        {
          // Transpile JS and JSX through Babel
          test:    /\.(js|jsx)$/,
          exclude: /node_modules/,
          use: {
            loader: 'babel-loader',
            options: {
              // Config lives in .babelrc
              cacheDirectory: true,
            },
          },
        },
      ],
    },

    // Suppress noisy size warnings in CI
    performance: {
      hints: isProd ? 'warning' : false,
    },

    stats: {
      // Clean output — show only errors and build summary
      all:      false,
      errors:   true,
      warnings: true,
      timings:  true,
      assets:   true,
    },
  };
};
