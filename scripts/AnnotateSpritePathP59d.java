import com.google.gson.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/** Replace three wrong or vague P5.9 comments (work/step210.md) without changing symbols or analysis. */
public class AnnotateSpritePathP59d extends GhidraScript {
  private static final Gson JSON=new GsonBuilder().setPrettyPrinting().create();
  private static final String ROM_SHA1="5c4695205413df7db52b9a184815a07783999971";
  private static final long ROM_START=0x08000000L, ROM_SIZE=0x800000L;
  private final Map<Long,String> annotations=new LinkedHashMap<>();

  @Override public void run() throws Exception {
    buildAnnotations();
    String[] a=getScriptArgs();
    if(a.length<2)throw new IllegalArgumentException("AnnotateSpritePathP59d.java <audit|apply|inspect> <output.json> [before.json]");
    if(a[0].equals("audit")&&a.length==2)audit(Paths.get(a[1]));
    else if(a[0].equals("apply")&&a.length==2)apply(Paths.get(a[1]));
    else if(a[0].equals("inspect")&&a.length==3)inspect(Paths.get(a[1]),Paths.get(a[2]));
    else throw new IllegalArgumentException("invalid mode or arguments");
  }

  private void buildAnnotations() {
    add(0x0800b7c0L,"M3 | Provenance: work/P0.3e_functions_by_witness.json and work/step210.md. Static reading only: calls Func_b798 when metadata->frames is null. Never called in any traced run; the traced null-frames path of SPR_476 is Func_b6b8 then Func_b798. Func_b7c0 is a local label, not an adopted name.");
    add(0x03002400L,"Outside the sprite chain in this project: this address lies inside a controlled-invocation copy of Func_a494 (03002000; forced entry, natural call not established): work/step37_runtime_funca494.md. In the separate P5.2 viewer context the same RAM address holds the viewer copy of Func_1dc8 (M12, forced entry): work/step44_runtime_func1dc8_ghidra_verification.json.");
    add(0x0800a97cL,"M7 | Provenance: work/step28_decode_verification.json and work/P0.3e_functions_by_witness.json. Decompressor used by codec 3 under a draw mode (traced on SPR_000, modes 1 to 15); the codec dispatch itself is in Func_aa0c. Func_a97c is a local label only.");
  }
  private void add(long at,String text){annotations.put(at,text);}
  private Address addr(long at){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(at);}
  private byte[] bytes(long at,int n)throws Exception{byte[] b=new byte[n];currentProgram.getMemory().getBytes(addr(at),b);return b;}
  private String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
  private String sha1(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1").digest(b));}
  private String digest(String s)throws Exception{return sha(s.getBytes(StandardCharsets.UTF_8));}
  private String functionDigest()throws Exception{StringBuilder s=new StringBuilder();FunctionIterator i=currentProgram.getFunctionManager().getFunctions(true);while(i.hasNext()){Function f=i.next();s.append(f.getEntryPoint()).append(':').append(f.getName()).append(':').append(f.getBody()).append('\n');}return digest(s.toString());}
  private String instructionDigest()throws Exception{StringBuilder s=new StringBuilder();InstructionIterator i=currentProgram.getListing().getInstructions(true);while(i.hasNext()){Instruction x=i.next();s.append(x.getAddress()).append(':').append(x.getLength()).append(':').append(x).append('\n');}return digest(s.toString());}
  private String dataDigest()throws Exception{StringBuilder s=new StringBuilder();DataIterator i=currentProgram.getListing().getDefinedData(true);while(i.hasNext()){Data x=i.next();s.append(x.getAddress()).append(':').append(x.getLength()).append(':').append(x.getDataType()).append('\n');}return digest(s.toString());}
  private JsonObject state()throws Exception{
    if(!sha1(bytes(ROM_START,(int)ROM_SIZE)).equals(ROM_SHA1))throw new IllegalStateException("ROM identity mismatch");
    JsonObject r=new JsonObject();r.addProperty("rom_sha1",ROM_SHA1);r.addProperty("rom_sha256",sha(bytes(ROM_START,(int)ROM_SIZE)));
    r.addProperty("function_count",currentProgram.getFunctionManager().getFunctionCount());r.addProperty("function_digest",functionDigest());
    r.addProperty("instruction_count",currentProgram.getListing().getNumInstructions());r.addProperty("instruction_digest",instructionDigest());
    r.addProperty("defined_data_count",currentProgram.getListing().getNumDefinedData());r.addProperty("data_digest",dataDigest());
    JsonArray entries=new JsonArray();for(long at:annotations.keySet()){JsonObject e=new JsonObject();e.addProperty("address",String.format("0x%08x",at));MemoryBlock b=currentProgram.getMemory().getBlock(addr(at));e.addProperty("mapped",b!=null);e.addProperty("comment",currentProgram.getListing().getComment(CommentType.PLATE,addr(at)));entries.add(e);}r.add("anchors",entries);
    return r;
  }
  private void audit(Path out)throws Exception{JsonObject s=state();s.addProperty("verified",true);s.addProperty("mode","before");Files.writeString(out,JSON.toJson(s)+"\n");println("P59D_AUDIT "+JSON.toJson(s));}
  private void apply(Path out)throws Exception{
    JsonObject before=state();String beforeFn=before.get("function_digest").getAsString(),beforeIns=before.get("instruction_digest").getAsString(),beforeData=before.get("data_digest").getAsString();
    int tx=currentProgram.startTransaction("Add P5.9d sprite-path provenance comments");boolean commit=false;
    try{for(Map.Entry<Long,String> e:annotations.entrySet()){Address a=addr(e.getKey());String old=currentProgram.getListing().getComment(CommentType.PLATE,a);int at=old==null?-1:old.indexOf("[P5.9] ");if(at<0||old.contains("[P5.9d]"))throw new IllegalStateException("no single [P5.9] note to replace at "+a);currentProgram.getListing().setComment(a,CommentType.PLATE,old.substring(0,at)+"[P5.9d] "+e.getValue());}commit=true;}finally{currentProgram.endTransaction(tx,commit);}
    JsonObject after=state();boolean preserved=beforeFn.equals(after.get("function_digest").getAsString())&&beforeIns.equals(after.get("instruction_digest").getAsString())&&beforeData.equals(after.get("data_digest").getAsString());
    after.addProperty("verified",preserved);after.addProperty("mode","apply");after.addProperty("previous_functions_instructions_data_unchanged",preserved);after.addProperty("annotations_added",annotations.size());
    Files.writeString(out,JSON.toJson(after)+"\n");if(!preserved)throw new IllegalStateException("non-comment program state changed");println("P59D_APPLY "+JSON.toJson(after));
  }
  private void inspect(Path out,Path applyPath)throws Exception{
    JsonObject applied=JsonParser.parseString(Files.readString(applyPath)).getAsJsonObject(),now=state();boolean comments=true;
    for(Map.Entry<Long,String> e:annotations.entrySet()){String actual=currentProgram.getListing().getComment(CommentType.PLATE,addr(e.getKey()));if(actual==null||!actual.contains("[P5.9d] "+e.getValue())||actual.contains("[P5.9] "))comments=false;}
    boolean stable=applied.get("rom_sha256").getAsString().equals(now.get("rom_sha256").getAsString())&&applied.get("function_digest").getAsString().equals(now.get("function_digest").getAsString())&&applied.get("instruction_digest").getAsString().equals(now.get("instruction_digest").getAsString())&&applied.get("data_digest").getAsString().equals(now.get("data_digest").getAsString());
    JsonObject result=new JsonObject();result.addProperty("verified",comments&&stable);result.addProperty("annotations_persist_after_reopen",comments);result.addProperty("program_state_matches_apply",stable);result.addProperty("annotations_count",annotations.size());result.add("state",now);Files.writeString(out,JSON.toJson(result)+"\n");if(!comments||!stable)throw new IllegalStateException("reopened annotation audit failed");println("P59D_INSPECT "+JSON.toJson(result));
  }
}
