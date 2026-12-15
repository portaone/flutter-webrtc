package org.webrtc.video;

import android.media.MediaCodecInfo;
import android.media.MediaCodecList;

import androidx.annotation.Nullable;

import org.webrtc.EglBase;
import org.webrtc.SoftwareVideoDecoderFactory;
import org.webrtc.VideoCodecInfo;
import org.webrtc.VideoDecoder;
import org.webrtc.VideoDecoderFactory;
import org.webrtc.WrappedVideoDecoderFactory;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class CustomVideoDecoderFactory implements VideoDecoderFactory {
    private SoftwareVideoDecoderFactory softwareVideoDecoderFactory = new SoftwareVideoDecoderFactory();
    private WrappedVideoDecoderFactory wrappedVideoDecoderFactory;
    private boolean forceSWCodec  = false;

    private List<String> forceSWCodecs = new ArrayList<>();

    public  CustomVideoDecoderFactory(EglBase.Context sharedContext) {
        this.wrappedVideoDecoderFactory = new WrappedVideoDecoderFactory(sharedContext);
    }

    public void setForceSWCodec(boolean forceSWCodec) {
        this.forceSWCodec = forceSWCodec;
    }

    public void setForceSWCodecList(List<String> forceSWCodecs) {
        this.forceSWCodecs = forceSWCodecs;
    }

    @Nullable
    @Override
    public VideoDecoder createDecoder(VideoCodecInfo videoCodecInfo) {
        if(forceSWCodec) {
            return softwareVideoDecoderFactory.createDecoder(videoCodecInfo);
        }
        if(!forceSWCodecs.isEmpty()) {
            if(forceSWCodecs.contains(videoCodecInfo.name)) {
                return softwareVideoDecoderFactory.createDecoder(videoCodecInfo);
            }
        }
        return wrappedVideoDecoderFactory.createDecoder(videoCodecInfo);
    }

    @Override
    public VideoCodecInfo[] getSupportedCodecs() {
        VideoCodecInfo[] codecs;
        if(forceSWCodec && forceSWCodecs.isEmpty()) {
            codecs = softwareVideoDecoderFactory.getSupportedCodecs();
        } else {
            codecs = wrappedVideoDecoderFactory.getSupportedCodecs();
        }

        VideoCodecInfo[] adjusted = withBaselineH264(withHigherH264Level(codecs));
        if (!softwareH264()) adjusted = withHighH264(adjusted);
        return withPacketizationModeZero(adjusted);
    }

    // Whether H.264 goes to the software factory, whose decoder has no High profile.
    private boolean softwareH264() {
        return forceSWCodec || forceSWCodecs.contains("H264");
    }

    // A SIP leg's stream reaches a Janus VideoRoom subscriber with no fmtp at all, which means
    // packetization-mode 0 (single NAL unit), while the hardware factory announces mode 1 only, so
    // the answer rejected such a stream. Every H.264 entry is announced in mode 0 too: the
    // depacketizer of mode 1 takes single NAL unit packets as they are.
    private VideoCodecInfo[] withPacketizationModeZero(VideoCodecInfo[] codecs) {
        List<VideoCodecInfo> out = new ArrayList<>(Arrays.asList(codecs));
        Set<String> announced = new HashSet<>();
        for (VideoCodecInfo codec : codecs) {
            if ("H264".equalsIgnoreCase(codec.name)) announced.add(h264Key(codec.params));
        }
        for (VideoCodecInfo codec : codecs) {
            if (!"H264".equalsIgnoreCase(codec.name)) continue;
            Map<String, String> params = new HashMap<>(codec.params);
            params.put("packetization-mode", "0");
            if (announced.add(h264Key(params))) {
                out.add(new VideoCodecInfo(codec.name, params, codec.scalabilityModes));
            }
        }
        return out.toArray(new VideoCodecInfo[0]);
    }

    // Safari offers H.264 High (640c1f) first, and a media server that takes the first H.264
    // profile of a publisher's offer forwards it to every subscriber. The hardware factory
    // announces High on Qualcomm and Exynos only, though the AVC decoders of other vendors
    // (MediaTek, Unisoc) decode it, so the answer rejected such a stream. High is announced, on the
    // same decoder, where a hardware AVC decoder of the device lists the High profile.
    private VideoCodecInfo[] withHighH264(VideoCodecInfo[] codecs) {
        VideoCodecInfo base = null;
        for (VideoCodecInfo codec : codecs) {
            if (!"H264".equalsIgnoreCase(codec.name)) continue;
            String id = codec.params.get("profile-level-id");
            if (id != null && id.toLowerCase().startsWith("64")) return codecs;
            if (base == null) base = codec;
        }
        if (base == null || !hardwareDecodesHigh()) return codecs;
        List<VideoCodecInfo> out = new ArrayList<>(Arrays.asList(codecs));
        Map<String, String> params = new HashMap<>(base.params);
        params.put("profile-level-id", "640c29");
        out.add(new VideoCodecInfo(base.name, params, base.scalabilityModes));
        return out.toArray(new VideoCodecInfo[0]);
    }

    @Nullable private static Boolean hardwareDecodesHigh;

    // Read once per process: the codec list of a device does not change while it runs.
    private static synchronized boolean hardwareDecodesHigh() {
        if (hardwareDecodesHigh == null) hardwareDecodesHigh = findHardwareHighDecoder();
        return hardwareDecodesHigh;
    }

    private static boolean findHardwareHighDecoder() {
        try {
            for (MediaCodecInfo info : new MediaCodecList(MediaCodecList.REGULAR_CODECS).getCodecInfos()) {
                if (info.isEncoder()) continue;
                String name = info.getName().toLowerCase();
                if (name.startsWith("omx.google.") || name.startsWith("c2.android.")) continue;
                for (String type : info.getSupportedTypes()) {
                    if (!"video/avc".equalsIgnoreCase(type)) continue;
                    for (MediaCodecInfo.CodecProfileLevel level : info.getCapabilitiesForType(type).profileLevels) {
                        if (level.profile == MediaCodecInfo.CodecProfileLevel.AVCProfileHigh) return true;
                    }
                }
            }
        } catch (RuntimeException e) {
            return false;
        }
        return false;
    }

    // Chrome offers H.264 Baseline (42001f) before Constrained Baseline, and a media server that
    // takes the first H.264 profile of a publisher's offer forwards that profile to every
    // subscriber. The hardware decoders announce Constrained Baseline only, so the answer rejects
    // such a stream, and a rejected first m-line of a bundled subscription takes the other streams
    // with it. Every Constrained Baseline entry is announced as Baseline too: the decoder is picked
    // by the codec name, and what WebRTC encoders make as Baseline is Constrained Baseline content.
    private VideoCodecInfo[] withBaselineH264(VideoCodecInfo[] codecs) {
        List<VideoCodecInfo> out = new ArrayList<>(Arrays.asList(codecs));
        Set<String> announced = new HashSet<>();
        for (VideoCodecInfo codec : codecs) {
            if ("H264".equalsIgnoreCase(codec.name)) announced.add(h264Key(codec.params));
        }
        for (VideoCodecInfo codec : codecs) {
            if (!"H264".equalsIgnoreCase(codec.name)) continue;
            String id = codec.params.get("profile-level-id");
            if (!isConstrainedBaseline(id)) continue;
            Map<String, String> params = new HashMap<>(codec.params);
            params.put("profile-level-id", "4200" + id.substring(4).toLowerCase());
            if (announced.add(h264Key(params))) {
                out.add(new VideoCodecInfo(codec.name, params, codec.scalabilityModes));
            }
        }
        return out.toArray(new VideoCodecInfo[0]);
    }

    // Constrained Baseline as RFC 6184 spells it: profile_idc 0x42 with constraint_set1 set and the
    // reserved bits clear, whichever of the other constraint flags the decoder writes (42e0, 42c0,
    // 4240...).
    private static boolean isConstrainedBaseline(@Nullable String profileLevelId) {
        if (profileLevelId == null || profileLevelId.length() != 6) return false;
        try {
            int idc = Integer.parseInt(profileLevelId.substring(0, 2), 16);
            int iop = Integer.parseInt(profileLevelId.substring(2, 4), 16);
            return idc == 0x42 && (iop & 0x40) != 0 && (iop & 0x0f) == 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    // What makes two H.264 entries the same entry: the profile and level, and the packetization mode.
    private static String h264Key(Map<String, String> params) {
        String id = params.get("profile-level-id");
        String mode = params.get("packetization-mode");
        return (id == null ? "" : id.toLowerCase()) + "/" + (mode == null ? "0" : mode);
    }

    private VideoCodecInfo[] withHigherH264Level(VideoCodecInfo[] codecs) {
        VideoCodecInfo[] adjustedCodecs = new VideoCodecInfo[codecs.length];
        for (int i = 0; i < codecs.length; i++) {
            VideoCodecInfo codec = codecs[i];
            if (!"H264".equalsIgnoreCase(codec.name)) {
                adjustedCodecs[i] = codec;
                continue;
            }

            String profileLevelId = codec.params.get("profile-level-id");
            if (profileLevelId == null || profileLevelId.length() != 6) {
                adjustedCodecs[i] = codec;
                continue;
            }

            String profile = profileLevelId.substring(0, 4);
            String level = profileLevelId.substring(4);
            if (Integer.parseInt(level, 16) >= 0x29) {
                adjustedCodecs[i] = codec;
                continue;
            }

            Map<String, String> params = new HashMap<>(codec.params);
            params.put("profile-level-id", profile + "29");
            adjustedCodecs[i] = new VideoCodecInfo(codec.name, params, codec.scalabilityModes);
        }

        return adjustedCodecs;
    }
}
