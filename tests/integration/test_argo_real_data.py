"""Guard the real-data requirement using downloaded inputs, not invented rows."""
from pathlib import Path
import argparse
import datetime
import hashlib
import json
import shutil
import tempfile
import unittest

import netCDF4
from argo_real_data import prepare_data


class RealArgoDataTests(unittest.TestCase):
    def test_every_selected_row_maps_to_an_actual_unique_sample(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory)/'observations.jsonl'
            sources, rows, info = prepare_data(DATA,RECORDS,manifest)
            proofs = [json.loads(line) for line in manifest.read_text().splitlines()]
            self.assertEqual(info['selected_observations_sha256'],hashlib.sha256(manifest.read_bytes()).hexdigest())
            self.assertEqual(info['repeated_observation_rows'],0)
            self.assertEqual(len(rows),RECORDS)
            self.assertEqual(len({tuple(p['observation_key']) for p in proofs}),RECORDS)
            files = {s['filename']: netCDF4.Dataset(s['path']) for s in sources}
            epoch = datetime.datetime(1950,1,1,tzinfo=datetime.timezone.utc)
            try:
                for row, proof in zip(rows,proofs):
                    ds = files[proof['source_filename']]
                    p,l = proof['profile_idx'],proof['level_idx']
                    self.assertEqual(float(ds['PRES'][p,l]),proof['pres_dbar'])
                    self.assertEqual(float(ds['TEMP'][p,l]),proof['temp_c'])
                    timestamp = round((epoch+datetime.timedelta(days=float(ds['JULD'][p]))).timestamp())
                    self.assertEqual(timestamp,proof['unix_s'])
                    self.assertEqual(row['timestamp_s'],timestamp-info['timestamp_origin_unix_s'])
                    self.assertEqual(row['depth_cm'],round(float(ds['PRES'][p,l])*100))
                    self.assertEqual(row['temperature_milli_c'],round(float(ds['TEMP'][p,l])*1000))
                    self.assertEqual(row,proof['record'])
                    self.assertIn(proof['pres_qc'],('1','2'))
                    self.assertIn(proof['temp_qc'],('1','2'))
            finally:
                for ds in files.values():
                    ds.close()

    def test_original_small_dataset_cannot_be_padded(self):
        with self.assertRaisesRegex(ValueError,'repetition is disabled'):
            prepare_data(SMALL,10000)

    def test_renaming_and_copying_one_file_cannot_create_observations(self):
        source = next(SMALL.glob('*.nc'))
        with tempfile.TemporaryDirectory() as directory:
            for i in range(100):
                shutil.copyfile(source,Path(directory)/f'copy{i:03}.nc')
            with self.assertRaisesRegex(ValueError,'repetition is disabled'):
                prepare_data(directory,10000)

    def test_distinct_file_bytes_with_same_profiles_are_not_new_observations(self):
        source = next(DATA.glob('*.nc'))
        with tempfile.TemporaryDirectory() as directory:
            first, second = Path(directory)/'first.nc',Path(directory)/'second.nc'
            shutil.copyfile(source,first)
            shutil.copyfile(source,second)
            with netCDF4.Dataset(second,'a') as ds:
                ds.setncattr('test_duplicate_version','metadata-only copy; never a new sample')
            self.assertNotEqual(hashlib.sha256(first.read_bytes()).digest(),hashlib.sha256(second.read_bytes()).digest())
            baseline = prepare_data(DATA,20)[2]['eligible_distinct_observations']
            info = prepare_data(directory,20)[2]
            self.assertEqual(info['eligible_distinct_observations'],baseline)
            self.assertGreater(info['excluded']['duplicate_profiles'],0)

    def test_receipt_mismatch_is_rejected(self):
        receipt = json.loads((DATA/'download.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            shutil.copyfile(DATA/receipt['filename'],Path(directory)/receipt['filename'])
            receipt['sha256']='0'*64
            (Path(directory)/'download.json').write_text(json.dumps(receipt))
            with self.assertRaisesRegex(ValueError,'no longer matches'):
                prepare_data(directory,20)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir',type=Path,required=True)
    parser.add_argument('--small-data-dir',type=Path,required=True)
    parser.add_argument('--records',type=int,default=10000)
    args, tests=parser.parse_known_args()
    DATA,SMALL=args.data_dir,args.small_data_dir
    RECORDS=args.records
    unittest.main(argv=[__file__]+tests,verbosity=2)
