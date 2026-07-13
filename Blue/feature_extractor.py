#!/usr/bin/env python3
import os
import time
import subprocess
import pandas as pd
import glob
import csv

PCAP_DIR = "pcaps"
OUTPUT_CSV = "flows.csv"

def extract_features(pcap_file):
    print(f"\n[*] Processing PCAP: {pcap_file} (Size: {os.path.getsize(pcap_file)} bytes)")
    temp_csv = pcap_file + ".csv"

    try:
        import sys
        result = subprocess.run(
            [sys.executable, __file__, '--internal-extract', pcap_file, temp_csv],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE
        )
        err_msg = result.stderr.decode('utf-8', errors='ignore').strip()
        if err_msg:
            print(f"[*] Sub-extractor stderr: {err_msg}")
        if result.returncode != 0:
            print(f"[!] Extractor crashed with return code {result.returncode}")
    except Exception as e:
        print(f"[!] Error invoking sub-extractor: {e}")

    if not os.path.exists(temp_csv):
        print(f"[!] Extraction failed: No CSV generated for {pcap_file}")
        _backup_pcap(pcap_file)
        return

    try:
        if os.path.getsize(temp_csv) == 0:
            print(f"[-] No TCP/UDP flows detected in {pcap_file}")
            try:
                import scapy.all as scapy
                pkts = scapy.rdpcap(pcap_file)
                if pkts:
                    print(f"    [*] Diagnostic: PCAP structurally valid! Contains {len(pkts)} packets.")
                    print(f"    [*] Diagnostic: First packet layers: {pkts[0].summary()}")
                else:
                    print(f"    [*] Diagnostic: Scapy parsed 0 packets — PCAP chunk is empty or incompatible.")
            except Exception as e:
                print(f"    [*] Diagnostic: Scapy rdpcap crashed: {e}")
            _backup_pcap(pcap_file)
            return

        # on_bad_lines='skip' drops rows whose column count doesn't match the header.
        df = pd.read_csv(temp_csv, on_bad_lines='skip')
        if not df.empty:
            feature_mapping = {
                'src_ip':            'Src IP',
                'flow_duration':     'Flow Duration',
                'tot_fwd_pkts':      'Total Fwd Packets',
                'tot_bwd_pkts':      'Total Bwd Packets',
                'totlen_fwd_pkts':   'Total Length of Fwd Packets',
                'totlen_bwd_pkts':   'Total Length of Bwd Packets',
                'fwd_pkt_len_mean':  'Fwd Packet Length Mean',
                'bwd_pkt_len_mean':  'Bwd Packet Length Mean',
                'flow_byts_s':       'Flow Bytes/s',
                'flow_pkts_s':       'Flow Packets/s',
                'fwd_iat_mean':      'Fwd IAT Mean',
                'fwd_iat_std':       'Fwd IAT Std',
                'bwd_iat_mean':      'Bwd IAT Mean',
                'syn_flag_cnt':      'SYN Flag Count',
                'ack_flag_cnt':      'ACK Flag Count',
                'rst_flag_cnt':      'RST Flag Count',
                'psh_flag_cnt':      'PSH Flag Count',
                'pkt_size_avg':      'Average Packet Size',
                'fwd_header_len':    'Fwd Header Length',
            }

            # Numeric feature keys only (src_ip is a string passthrough)
            numeric_keys = [k for k in feature_mapping if k != 'src_ip']
            available = [col for col in numeric_keys if col in df.columns]
            if not available:
                print(f"[-] Fatal Column Mismatch: None of the expected columns found in output.")
                print(f"    [*] Columns present: {list(df.columns)}")
                _backup_pcap(pcap_file)
                return

            cols_to_keep = (['src_ip'] if 'src_ip' in df.columns else []) + available
            df_selected = df[cols_to_keep].rename(columns=feature_mapping)

            if not os.path.exists(OUTPUT_CSV):
                df_selected.to_csv(OUTPUT_CSV, index=False)
            else:
                df_selected.to_csv(OUTPUT_CSV, mode='a', header=False, index=False)

            print(f"[+] Successfully extracted {len(df_selected)} flows and appended to {OUTPUT_CSV}")
            try:
                os.remove(pcap_file)
            except Exception:
                pass
        else:
            print(f"[-] No flows detected in {pcap_file}")
            _backup_pcap(pcap_file)

    except Exception as e:
        print(f"[!] Error processing CSV: {e}")
        _backup_pcap(pcap_file)
    finally:
        try:
            os.remove(temp_csv)
        except Exception:
            pass


def _backup_pcap(pcap_file):
    """Move a failed/empty PCAP to the backup directory."""
    backup_dir = "pcap_backup"
    os.makedirs(backup_dir, exist_ok=True)
    try:
        import shutil
        dest = os.path.join(backup_dir, os.path.basename(pcap_file))
        shutil.move(pcap_file, dest)
        print(f"[*] Backed up failed PCAP to {dest}")
    except Exception as e:
        print(f"[!] Failed to backup PCAP: {e}")


def main():
    import sys

    if len(sys.argv) == 4 and sys.argv[1] == '--internal-extract':
        target_pcap = sys.argv[2]
        target_csv  = sys.argv[3]

        import scapy.config
        scapy.config.conf.use_mmap = False

        from cicflowmeter.sniffer import create_sniffer
        import inspect

        try:
            import cicflowmeter.flow_session
            _fs = cicflowmeter.flow_session.FlowSession

            _handler_name = None
            for _candidate in ('on_packet_received', 'on_packet'):
                if hasattr(_fs, _candidate):
                    _handler_name = _candidate
                    break

            if _handler_name:
                _orig_handler = getattr(_fs, _handler_name)
                def _safe_handler(self, packet):
                    try:
                        _orig_handler(self, packet)
                    except Exception:
                        pass
                setattr(_fs, _handler_name, _safe_handler)
            else:
                print("[*] Monkey-patch warning: no known packet-handler method found on FlowSession — skipping.", file=sys.stderr)

        except Exception as e:
            print(f"[*] Monkey-patch warning: {e}", file=sys.stderr)

        sig    = inspect.signature(create_sniffer)
        params = list(sig.parameters.keys())

        kwargs = {}
        if 'input_file'       in params: kwargs['input_file']       = target_pcap
        if 'input_interface'  in params: kwargs['input_interface']  = None
        if 'output_mode'      in params: kwargs['output_mode']      = 'csv'
        if 'output_file'      in params: kwargs['output_file']      = target_csv
        if 'output'           in params: kwargs['output']           = target_csv
        if 'verbose'          in params: kwargs['verbose']          = False

        # Pass the explicit field list only when the parameter exists,
        # to avoid the PyPI string-split bug on some versions.
        if 'fields' in params:
            kwargs['fields'] = (
                "src_ip,dst_ip,src_port,dst_port,src_mac,dst_mac,protocol,timestamp,"
                "flow_duration,tot_fwd_pkts,tot_bwd_pkts,totlen_fwd_pkts,totlen_bwd_pkts,"
                "fwd_pkt_len_max,fwd_pkt_len_min,fwd_pkt_len_mean,fwd_pkt_len_std,"
                "bwd_pkt_len_max,bwd_pkt_len_min,bwd_pkt_len_mean,bwd_pkt_len_std,"
                "flow_byts_s,flow_pkts_s,flow_iat_mean,flow_iat_std,flow_iat_max,flow_iat_min,"
                "fwd_iat_tot,fwd_iat_mean,fwd_iat_std,fwd_iat_max,fwd_iat_min,"
                "bwd_iat_tot,bwd_iat_mean,bwd_iat_std,bwd_iat_max,bwd_iat_min,"
                "fwd_psh_flags,bwd_psh_flags,fwd_urg_flags,bwd_urg_flags,"
                "fwd_header_len,bwd_header_len,fwd_pkts_s,bwd_pkts_s,"
                "pkt_len_min,pkt_len_max,pkt_len_mean,pkt_len_std,pkt_len_var,"
                "fin_flag_cnt,syn_flag_cnt,rst_flag_cnt,psh_flag_cnt,ack_flag_cnt,"
                "urg_flag_cnt,cwe_flag_count,ece_flag_cnt,down_up_ratio,pkt_size_avg,"
                "fwd_seg_size_avg,bwd_seg_size_avg,fwd_byts_b_avg,fwd_pkts_b_avg,"
                "fwd_blk_rate_avg,bwd_byts_b_avg,bwd_pkts_b_avg,bwd_blk_rate_avg,"
                "subflow_fwd_pkts,subflow_fwd_byts,subflow_bwd_pkts,subflow_bwd_byts,"
                "init_fwd_win_byts,init_bwd_win_byts,fwd_act_data_pkts,fwd_seg_size_min,"
                "active_mean,active_std,active_max,active_min,"
                "idle_mean,idle_std,idle_max,idle_min"
            )

        ret = create_sniffer(**kwargs)

        # create_sniffer returns (sniffer, session) in most versions.
        # Capture BOTH — the session holds the populated flow table.
        if isinstance(ret, tuple):
            sniffer      = ret[0]
            flow_session = ret[1] if len(ret) > 1 else None
        else:
            sniffer      = ret
            flow_session = None

        sniffer.start()
        sniffer.join()
        if flow_session is not None and hasattr(flow_session, 'flows') and flow_session.flows:
            try:
                file_exists = os.path.exists(target_csv) and os.path.getsize(target_csv) > 0
                existing_columns = None
                if file_exists:
                    try:
                        with open(target_csv, 'r', newline='') as fh:
                            existing_columns = next(csv.reader(fh))
                    except Exception:
                        existing_columns = None

                mode    = 'a' if file_exists else 'w'
                flushed = 0

                with open(target_csv, mode, newline='') as f:
                    writer         = csv.writer(f, quoting=csv.QUOTE_ALL)
                    header_written = file_exists

                    for flow in list(flow_session.flows.values()):
                        try:
                            data = flow.get_data()

                            if not header_written:
                                existing_columns = list(data.keys())
                                writer.writerow(existing_columns)
                                header_written = True

                            if existing_columns is not None:
                                row = [data.get(col, "") for col in existing_columns]
                            else:
                                row = list(data.values())

                            writer.writerow(row)
                            flushed += 1
                        except Exception:
                            pass

                if flushed:
                    print(f"[*] Flushed {flushed} remaining active flows to CSV.", file=sys.stderr)
            except Exception as e:
                print(f"[*] Manual flush warning: {e}", file=sys.stderr)

        sys.exit(0)

    if not os.path.exists(PCAP_DIR):
        os.makedirs(PCAP_DIR)

    print(f"[*] Feature Extractor started. Monitoring '{PCAP_DIR}/' for new PCAP chunks...")

    while True:
        try:
            pcaps = glob.glob(os.path.join(PCAP_DIR, "*.pcap"))
            pcaps.sort(key=os.path.getmtime)   # oldest first

            for pcap_file in pcaps:
                time.sleep(1)   # let receiver finish closing the file
                extract_features(pcap_file)

            time.sleep(5)

        except KeyboardInterrupt:
            print("\n[*] Shutting down Feature Extractor...")
            break
        except Exception as e:
            print(f"[!] Extractor poll error: {e}")
            time.sleep(5)


if __name__ == '__main__':
    main()
