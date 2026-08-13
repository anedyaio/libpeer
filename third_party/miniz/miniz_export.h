/* Hand-written stand-in for CMake's GenerateExportHeader output (upstream
 * miniz generates this at build time; we vendor the sources directly into a
 * static component, so there's no shared-library import/export boundary). */
#ifndef MINIZ_EXPORT_H
#define MINIZ_EXPORT_H

#define MINIZ_EXPORT
#define MINIZ_NO_EXPORT
#define MINIZ_DEPRECATED

#endif /* MINIZ_EXPORT_H */
