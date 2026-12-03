package org.webrtc.video;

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

        return withBaselineH264(withHigherH264Level(codecs));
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
