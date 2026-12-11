// The 1.1.1 chroot cell was removed from the package path. This file
// re-exports the 1.3.0 pivot_root cell. The old source is in
// legacy/1.1.1-quarantine/ and is not part of the published package.
export {
  probeCells, createStaging, stagePayload, writeMarker, readMarker,
  listCellMarkers, destroyStaging, runSoftCell, runHardCell,
} from './scripture-armor/cell.mjs';
